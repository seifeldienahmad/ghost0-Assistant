"""
ghost0 - AI-powered penetration testing assistant for CTFs and bug bounty hunting.
Integrates web learning, attack chain building, tactical knowledge management, and secure command execution.

Author: 0xdaphantom
Version: 1.1
Updated: May 24, 2026

Features:
- AI-powered analysis with Ollama
- Knowledge management with vector DB (Chroma)
- Attack chain building
- Web learning capability
- Tactical memory system
- SECURE COMMAND EXECUTION (run: prefix)
- Step-by-step reasoning engine
- Output parsing for common tools
"""
import requests
import json
import time
import os
import sys
import argparse
from typing import Optional, Dict, List
from collections import deque
from dotenv import load_dotenv

from langchain_chroma import Chroma
from langchain_ollama import OllamaEmbeddings

from src.web_learner import learn_from_web
from src.attack_engine import (
    build_attack_chain,
    get_state,
    response_analyzer
)
from src.knowledge_engine import (
    score_content,
    semantic_duplicate
)
from src.build_rag import load_documents, build_database
from config.logger_config import get_logger

# Import new execution modules
from modules.executor import CommandExecutor, execute_command
from modules.reasoning import analyze_output, format_analysis
from parsers import parse_tool_output, get_parser_summary

load_dotenv()

logger = get_logger(__name__)

# VERSION
VERSION = "1.1"
UPDATED = "May 24, 2026"

# -----------------------
# CONFIG
# -----------------------
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_EMBEDDING_MODEL = os.getenv("OLLAMA_EMBEDDING_MODEL", "qwen2.5:3b")
OLLAMA_CHAT_MODEL = os.getenv("OLLAMA_CHAT_MODEL", "qwen2.5:7b")
MODEL = os.getenv("OLLAMA_DEFAULT_MODEL", "ghost0")

MEM_FILE = "memory.json"
CHECK_FILE = "data_check.txt"
RAG_DB_PATH = os.getenv("RAG_DB_PATH", "./rag_db")

MEMORY_SIZE = int(os.getenv("MEMORY_SIZE", "10"))
TACTICAL_MEMORY_SIZE = int(os.getenv("TACTICAL_MEMORY_SIZE", "8"))

memory: deque = deque(maxlen=MEMORY_SIZE)
tactical_memory: deque = deque(maxlen=TACTICAL_MEMORY_SIZE)

# -----------------------
# RAG INIT
# -----------------------
db: Optional[Chroma] = None
embeddings: Optional[OllamaEmbeddings] = None


def initialize_rag() -> bool:
    """
    Initialize RAG database and embeddings.
    
    Returns:
        True if successful, False otherwise
    """
    global db, embeddings
    
    try:
        logger.info("Initializing RAG system...")
        
        # Test Ollama connection
        try:
            r = requests.get(f"{OLLAMA_HOST}/api/tags", timeout=5)
            r.raise_for_status()
            logger.info("Ollama connection OK")
        except requests.RequestException as e:
            logger.error(f"Cannot connect to Ollama at {OLLAMA_HOST}: {e}")
            logger.info("Make sure Ollama is running: ollama serve")
            return False
        
        # Initialize embeddings
        embeddings = OllamaEmbeddings(model=OLLAMA_EMBEDDING_MODEL)
        logger.debug(f"Embeddings initialized: {OLLAMA_EMBEDDING_MODEL}")
        
        # Initialize database
        db = Chroma(
            persist_directory=RAG_DB_PATH,
            embedding_function=embeddings
        )
        logger.info(f"RAG database initialized at {RAG_DB_PATH}")
        
        return True
    
    except Exception as e:
        logger.error(f"RAG initialization failed: {e}")
        db = None
        embeddings = None
        return False


# -----------------------
# Load Context
# -----------------------
def load_context() -> str:
    """Load system context from file."""
    try:
        with open("context.txt", "r") as f:
            content = f.read()
            logger.debug(f"Loaded context: {len(content)} chars")
            return content
    except FileNotFoundError:
        logger.warning("context.txt not found")
        return ""
    except IOError as e:
        logger.error(f"Failed to load context: {e}")
        return ""


# -----------------------
# Retrieve Knowledge
# -----------------------
def retrieve_knowledge(query: str) -> str:
    """
    Retrieve relevant knowledge from RAG database.
    
    Args:
        query: Query string
    
    Returns:
        Formatted knowledge string
    """
    if db is None:
        return ""
    
    try:
        docs = db.similarity_search_with_score(query, k=3)
        
        if not docs:
            logger.debug(f"No similar documents found for: {query}")
            return ""
        
        ranked = []
        
        for doc, score in docs:
            content = doc.page_content
            boost = 0
            
            # Boost relevant content
            if "payload" in content.lower():
                boost += 0.15
            if "cve-" in content.lower():
                boost += 0.15
            if "enumeration" in content.lower():
                boost += 0.10
            
            ranked.append((content, score - boost))
        
        ranked.sort(key=lambda x: x[1])
        
        result = "\n\n".join([x[0] for x in ranked[:3]])
        logger.debug(f"Retrieved {len(ranked)} documents")
        return result
    
    except Exception as e:
        logger.error(f"Knowledge retrieval failed: {e}")
        return ""


# -----------------------
# Tactical Memory
# -----------------------
def format_tactical_memory() -> str:
    """Format tactical memory for prompt."""
    if not tactical_memory:
        return ""
    
    out = []
    
    for item in tactical_memory:
        try:
            out.append(
                f"""
Target: {item.get("target", "N/A")}
Service: {item.get("service", "N/A")}
Payload: {item.get("payload", "N/A")[:100]}
Result: {item.get("result", "N/A")}
"""
            )
        except (KeyError, TypeError) as e:
            logger.debug(f"Error formatting tactical memory: {e}")
            continue
    
    return "\n".join(out)


# -----------------------
# Persistent Memory
# -----------------------
def load_memory() -> None:
    """Load memory from JSON file."""
    global memory
    
    if os.path.exists(MEM_FILE):
        try:
            with open(MEM_FILE, "r") as f:
                data = json.load(f)
                memory = deque(data, maxlen=MEMORY_SIZE)
                logger.info(f"Loaded {len(memory)} memory entries")
        except json.JSONDecodeError as e:
            logger.error(f"Failed to load memory: {e}")
        except IOError as e:
            logger.error(f"Failed to read memory file: {e}")


def save_memory() -> None:
    """Save memory to JSON file."""
    try:
        with open(MEM_FILE, "w") as f:
            json.dump(list(memory), f, indent=2)
        logger.debug(f"Saved {len(memory)} memory entries")
    except IOError as e:
        logger.error(f"Failed to save memory: {e}")


# -----------------------
# DB Monitor
# -----------------------
def update_data_check() -> None:
    """Update database statistics file."""
    if db is None:
        return
    
    try:
        count = db._collection.count()
        
        with open(CHECK_FILE, "w") as f:
            f.write(f"Total Intelligence Units: {count}\n")
            f.write(f"Last Update: {time.ctime()}\n")
        
        logger.info(f"Database check: {count} units")
    
    except Exception as e:
        logger.error(f"Database monitoring failed: {e}")


# -----------------------
# Strategic Advice
# -----------------------
def get_strategic_advice(target: str = "target") -> str:
    """
    Get strategic advice based on attack state.
    
    Args:
        target: Target name/IP
    
    Returns:
        Strategic advice string
    """
    state = get_state(target)
    
    if not state:
        return ""
    
    out = ["\n[Strategic Decision Engine]"]
    services = state.get("services", {})
    
    for svc, data in services.items():
        stage = data.get("stage")
        
        if stage == "enumeration":
            out.append(f"- {svc}: enumerate deeper / search exploits")
        elif stage == "initial_access":
            out.append(f"- {svc}: stabilize foothold")
        elif stage == "privilege_escalation":
            out.append(f"- {svc}: check sudo / kernel / SUID")
    
    return "\n".join(out)


# -----------------------
# Prompt Builder
# -----------------------
def build_prompt(
    user_input: str,
    attack_chain: str = ""
) -> str:
    """
    Build the prompt for the LLM.
    
    Args:
        user_input: User query
        attack_chain: Attack chain information
    
    Returns:
        Complete prompt string
    """
    context = load_context()
    rag = retrieve_knowledge(user_input)
    memory_context = "\n".join(memory)
    tactical_context = format_tactical_memory()
    strategy = get_strategic_advice()
    
    prompt = f"""
{context[:600]}

====================
TACTICAL MEMORY
====================

{tactical_context[:1200]}

====================
RELEVANT KNOWLEDGE
====================

{rag[:1800]}

====================
CHAT MEMORY
====================

{memory_context[:1200]}

====================
ATTACK CHAIN
====================

{attack_chain[:1500]}

====================
STRATEGIC REASONING
====================

{strategy[:1200]}

====================
USER
====================

{user_input}

ghost0) """
    
    return prompt


# -----------------------
# Single-Step Prompt Builder
# -----------------------
def build_single_step_prompt(user_input: str) -> str:
    """
    Build a lightweight prompt for single next-step suggestion.
    
    Args:
        user_input: User query
    
    Returns:
        Concise prompt string for focused single-step advice
    """
    context = load_context()
    rag = retrieve_knowledge(user_input)
    
    prompt = f"""
{context[:300]}

====================
RELEVANT KNOWLEDGE
====================

{rag[:800]}

====================
REQUEST
====================

{user_input}

IMPORTANT: Suggest only ONE NEXT STEP. Be concise and direct. Do not provide full methodology or multiple options.

ghost0) """
    
    return prompt


# -----------------------
# Tactical Learning
# -----------------------
def process_response(
    user_input: str,
    response: str
) -> None:
    """
    Process response and extract tactical findings.
    
    Args:
        user_input: User query
        response: LLM response
    """
    findings = response_analyzer(response)
    
    for finding in findings:
        tactical_memory.append({
            "target": "lab",
            "service": "unknown",
            "payload": user_input[:100],
            "result": finding
        })
        logger.debug(f"Tactical finding: {finding}")


def generate_writeup() -> None:
    """Generate a writeup file containing the chat methodology."""
    writeup_name = input("Enter writeup filename (default: methodology.txt): ").strip()
    if writeup_name:
        writeup_path = f"writeups/{writeup_name}.txt"
    else:
        writeup_path = f"writeups/methodology{time.strftime('%Y-%m-%d_%H-%M-%S')}.txt"
    try:
        with open(writeup_path, "w") as f:
            f.write("# Pentest Methodology from Chat Session\n\n")
            f.write("This writeup contains the methodology discussed during the ghost0 assistant session.\n\n")
            f.write("## Chat History\n\n")
            for i, item in enumerate(memory):
                f.write(f"{i+1}. {item}\n")
            f.write("\n## Tactical Memory\n\n")
            for item in tactical_memory:
                f.write(f"- Target: {item.get('target', 'N/A')}\n")
                f.write(f"  Service: {item.get('service', 'N/A')}\n")
                f.write(f"  Payload: {item.get('payload', 'N/A')}\n")
                f.write(f"  Result: {item.get('result', 'N/A')}\n\n")
        print(f"[+] Writeup generated: {writeup_path}")
        logger.info(f"Writeup generated at {writeup_path}")
    except Exception as e:
        logger.error(f"Failed to generate writeup: {e}")
        print(f"[!] Failed to generate writeup: {e}")


def shutdown_procedure() -> None:
    """
    Run shutdown tasks before exiting.

    This includes saving memory, generating writeup, and rebuilding the RAG database.
    """
    print("[+]Running shutdown procedure")
    save_memory()

    # Generate methodology writeup
    generate_writeup()

    try:
        print("[+] Building RAG database before exit...")
        documents = load_documents()
        if documents:
            build_database(documents)
        else:
            print("[!] ", logger.warning("No documents available for RAG rebuild"))
    except Exception as e:
        logger.error(f"Shutdown RAG build failed: {e}")
        print(f"[!] Shutdown build failed: {e}")


# -----------------------
# ASK ENGINE
# -----------------------
def ask(user_input: str) -> None:
    """
    Process user query and generate response.
    
    Args:
        user_input: User input string
    """
    # Single Next Step Mode
    if user_input.startswith("next:"):
        request = user_input.replace("next:", "").strip()
        
        logger.info(f"Single-step mode: {request[:50]}...")
        print(f"[*] Single next step:")
        
        prompt = build_single_step_prompt(request)
        
        try:
            logger.debug(f"Querying {MODEL} with single-step prompt")
            
            r = requests.post(
                OLLAMA_URL,
                json={
                    "model": MODEL,
                    "prompt": prompt,
                    "stream": True
                },
                stream=True,
                timeout=300
            )
            r.raise_for_status()
            
            print("ghost0) ", end="", flush=True)
            full_response = ""
            
            for line in r.iter_lines():
                if line:
                    try:
                        token = json.loads(line.decode()).get("response", "")
                        print(token, end="", flush=True)
                        full_response += token
                    
                    except json.JSONDecodeError as e:
                        logger.debug(f"Failed to parse response line: {e}")
                        continue
            
            print()
            
            # Store in memory
            memory.append(f"User (single-step): {request}")
            memory.append(f"ghost0: {full_response[:500]}")
            save_memory()
            
            logger.info("Single-step response processed")
        
        except requests.RequestException as e:
            logger.error(f"LLM request failed: {e}")
            print(f"[ERROR] Connection failed: {e}")
        
        except json.JSONDecodeError as e:
            logger.error(f"Response parsing failed: {e}")
            print(f"[ERROR] Invalid response format: {e}")
        
        except Exception as e:
            logger.error(f"Unexpected error: {e}")
            print(f"[ERROR] {e}")
        
        return
    
    # Command Execution (NEW)
    if user_input.startswith("run:"):
        command = user_input.replace("run:", "").strip()
        
        logger.info(f"Executing command: {command[:50]}...")
        print(f"[*] Executing: {command}")
        
        # Execute command
        executor = CommandExecutor()
        success, stdout, stderr = executor.execute(
            command,
            timeout=300,
            require_confirmation=True
        )
        
        if success:
            print(f"\n[+] Success!")
            print(f"\n--- OUTPUT ---")
            print(stdout[:2000])  # Limit output display
            
            # Analyze output
            if stdout:
                tool_name = command.split()[0]
                analysis = analyze_output(tool_name, stdout)
                print(format_analysis(analysis))
                
                # Store in memory for LLM context
                memory.append(f"Command: {command[:100]}")
                memory.append(f"Result: {get_parser_summary(tool_name, stdout)}")
                
                # Tactical learning
                tactical_memory.append({
                    "target": "lab",
                    "service": tool_name,
                    "payload": command[:100],
                    "result": get_parser_summary(tool_name, stdout)
                })
        else:
            print(f"\n[!] Failed!")
            if stderr:
                print(f"\n--- ERROR ---")
                print(stderr[:500])
        
        save_memory()
        logger.info(f"Command execution completed (success={success})")
        return
    
    # Web Learning
    if user_input.startswith("learn:"):
        query = user_input.replace("learn:", "").strip()
        
        if not db:
            logger.error("Database not initialized for learning")
            print("[!] Database not ready for learning")
            return
        
        logger.info(f"Starting web learning for: {query}")
        print(f"[*] ghost0 is looking for ingredients to cook: {query}")
        
        try:
            learn_from_web(
                query=query,
                db=db,
                embeddings=embeddings,
                ollama_url=OLLAMA_URL,
                model=OLLAMA_CHAT_MODEL,
                score_fn=score_content,
                dedup_fn=lambda x: semantic_duplicate(db, embeddings, x)
            )
            update_data_check()
        except Exception as e:
            logger.error(f"Web learning failed: {e}")
            print(f"[!] Learning error: {e}")
        
        return
    
    # Attack Chain
    attack_chain = ""
    
    if "/tcp" in user_input or "nmap" in user_input.lower():
        logger.debug("Building attack chain from nmap output")
        attack_chain = build_attack_chain(user_input)
    
    # Build Prompt
    prompt = build_prompt(user_input, attack_chain)
    
    try:
        logger.debug(f"Querying {MODEL} with prompt length: {len(prompt)}")
        
        r = requests.post(
            OLLAMA_URL,
            json={
                "model": MODEL,
                "prompt": prompt,
                "stream": True
            },
            stream=True,
            timeout=300
        )
        r.raise_for_status()
        
        print("ghost0) ", end="", flush=True)
        full_response = ""
        
        for line in r.iter_lines():
            if line:
                try:
                    token = json.loads(line.decode()).get("response", "")
                    print(token, end="", flush=True)
                    full_response += token
                
                except json.JSONDecodeError as e:
                    logger.debug(f"Failed to parse response line: {e}")
                    continue
        
        print()
        
        # Save Memory
        memory.append(f"User: {user_input}")
        memory.append(f"ghost0: {full_response[:500]}")
        save_memory()
        
        # Tactical Learning
        process_response(user_input, full_response)
        logger.info("Response processed and stored")
    
    except requests.RequestException as e:
        logger.error(f"LLM request failed: {e}")
        print(f"[ERROR] Connection failed: {e}")
    
    except json.JSONDecodeError as e:
        logger.error(f"Response parsing failed: {e}")
        print(f"[ERROR] Invalid response format: {e}")
    
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        print(f"[ERROR] {e}")


# -----------------------
# HELP & USAGE
# -----------------------
def print_help() -> None:
    """Print help message."""
    help_text = f"""
╔══════════════════════════════════════════════════════════════╗
║          ghost0 - AI Penetration Testing Assistant           ║
║                    Version {VERSION} (Updated {UPDATED})     ║
╚══════════════════════════════════════════════════════════════╝

COMMANDS:
  next:         Get a single focused next step suggestion
  run:          Execute allowed security tools
  learn:        Learn from web resources
  help          Display this help message
  exit/kill     Exit ghost0

EXAMPLES:

  [+] Single next step (focused suggestion):
      next: I found port 22 SSH open. What should I do?
      next: Got a 403 Forbidden on /admin. What's next?

  [+] Execute Nmap scan:
      run: nmap -sV 10.10.10.5

  [+] Run FFuf fuzzer:
      run: ffuf -u http://target/FUZZ -w wordlist.txt

  [+] Test SSH credentials:
      run: hydra -L users.txt -P pass.txt ssh://target

  [+] Learn from OWASP:
      learn: OWASP Top 10

COMMAND-LINE OPTIONS:

  python3 -m src.ghost0                              # Interactive mode
  python3 -m src.ghost0 --single-step "your query"  # Single next step
  python3 -m src.ghost0 -s "your query"             # Short form
  python3 -m src.ghost0 --command "run: nmap ..."   # Execute & exit
  python3 -m src.ghost0 --help-commands             # Show this help

ALLOWED TOOLS (run: prefix):
  - Network: nmap, rustscan, nikto, gobuster, ffuf, dirsearch
  - Enumeration: enum4linux, smbclient, crackmapexec, netexec
  - Scanning: nuclei, sqlmap, searchsploit, whatweb, wafw00f
  - Cracking: hydra, hashcat, john
  - System: curl, wget, ping, traceroute, ssh, ftp, dig, whois
  - Utils: ls, cat, grep, awk, sed, ss, netstat, ps, id, uname

SINGLE-STEP MODE TIPS:
  - Use 'next:' when you want ONE focused suggestion
  - Use normal chat for full methodology
  - Perfect for quick decision-making during active pentesting
  - Ideal when you're already deep into a target

FULL METHODOLOGY MODE:
  - Ask normal questions without 'next:' prefix
  - Gets full strategic advice
  - Includes tactical memory and knowledge base context
  - Better for planning and understanding attack chains

SECURITY MODEL:
  - Whitelist-based execution (only approved tools allowed)
  - No shell operators (|, &&, ;, etc.)
  - No destructive commands (rm, mkfs, shutdown, etc.)
  - Sudo support with secure password handling
  - Output parsing and AI analysis
  - Step-by-step reasoning and recommendations

═══════════════════════════════════════════════════════════════
"""
    print(help_text)


def create_argument_parser() -> argparse.ArgumentParser:
    """Create command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="ghost0",
        description="AI-powered penetration testing assistant v1.1",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 -m src.ghost0                    # Interactive mode
  python3 -m src.ghost0 --help-commands    # Show available commands
  python3 -m src.ghost0 --version          # Show version info
  python3 -m src.ghost0 --single-step "your question"  # Single next step
        """
    )
    
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"ghost0 v{VERSION} (Updated: {UPDATED})"
    )
    
    parser.add_argument(
        "--help-commands",
        action="store_true",
        help="Show available commands and examples"
    )
    
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suppress banner and startup messages"
    )
    
    parser.add_argument(
        "-c", "--command",
        type=str,
        help="Execute single command and exit"
    )
    
    parser.add_argument(
        "-s", "--single-step",
        type=str,
        help="Get a single next step suggestion (brief, focused)"
    )
    
    return parser


# -----------------------
# MAIN
# -----------------------
if __name__ == "__main__":
    # Parse arguments
    parser = create_argument_parser()
    args = parser.parse_args()
    
    # Show help if requested
    if args.help_commands:
        print_help()
        sys.exit(0)
    
    # Startup banner
    print("\n╔═══════════════════════════════════════════════════════════╗")
    print("║          ghost0 AI Penetration Testing Assistant          ║")
    print(f"║                v{VERSION} (Updated {UPDATED})                ║")
    print("║                   Author: 0xdaphantom                     ║")
    print("║        Command Execution | AI Analysis | Red Team Ops     ║")
    print("╚═══════════════════════════════════════════════════════════╝")
    
    print("=" * 60)
    print(f"Welcome, Sir! ghost0 is ready to cook! Type 'help' for commands.")
    print("=" * 60)
    
    # Initialize systems
    load_memory()
    
    rag_ready = initialize_rag()
    if not rag_ready:
        logger.warning("RAG system failed to initialize")
        logger.warning("Warning: RAG system not available (web learning disabled)")
    
    update_data_check()
    
    print("Systems initialized. Type 'help' for commands, 'run:' to execute tools, or 'kill' to exit.")
    print("Example: run: nmap -sV 10.10.10.5")
    
    # Single command mode
    if args.command:
        logger.info(f"Executing single command: {args.command}")
        ask(args.command)
        logger.info("Single command completed")
        sys.exit(0)
    
    # Single-step mode
    if args.single_step:
        logger.info(f"Single-step mode: {args.single_step}")
        ask(f"next: {args.single_step}")
        logger.info("Single-step suggestion completed")
        sys.exit(0)
    
    # Interactive mode
    try:
        while True:
            try:
                cmd = input("0xdaphantom) ")
            except EOFError:
                logger.info("EOF received, shutting down")
                shutdown_procedure()
                break

            # Handle special commands
            if cmd.lower() in ["exit", "kill"]:
                logger.info("User initiated shutdown")
                shutdown_procedure()
                break

            if cmd.lower() in ["help", "h", "?"]:
                print_help()
                continue

            if cmd.lower() in ["clear", "cls"]:
                os.system("clear" if os.name != "nt" else "cls")
                continue

            if cmd.strip():
                ask(cmd)

    except KeyboardInterrupt:
        logger.warning("Keyboard interrupt detected")
        print("\n[!] Force shutdown detected.")
        shutdown_procedure()
    
    except Exception as e:
        logger.error(f"Unexpected error in main loop: {e}")
        print(f"\n[!] Fatal error: {e}")
    
    finally:
        logger.info("Shutting down...")
        print("\n[*] Final database audit...")
        update_data_check()
        print("[*] Rebuilding RAG database...")
        import subprocess
        subprocess.run(["python3", "-m", "src.build_rag"])
        print("[+] Goodbye, Sir.")
        logger.info(f"Shutdown complete at {time.ctime()}")

