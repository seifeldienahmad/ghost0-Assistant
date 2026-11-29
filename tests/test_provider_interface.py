import importlib


def test_provider_stream_event_module_imports_and_factory_methods():
    module = importlib.import_module("core.interfaces.provider")

    event = module.ProviderStreamEvent.text_delta("hello")
    completed = module.ProviderStreamEvent.completed()

    assert event.type is module.StreamEventType.TEXT_DELTA
    assert event.text == "hello"
    assert completed.type is module.StreamEventType.COMPLETED
    assert completed.text == ""
