"""A stand-in for the Anthropic SDK, for the tests only. It sends nothing anywhere: each call is
recorded in CALLS and answered by the next response in SCRIPT."""
from types import SimpleNamespace

SCRIPT = []   # responses, consumed in order
CALLS = []    # (method, keyword arguments) for every call
KEYS = []     # the api_key each client was built with


def reset():
    SCRIPT.clear()
    CALLS.clear()
    KEYS.clear()


def response(text=None, stop_reason="end_turn", model="stub-model", tokens=(10, 5, 0)):
    """A message as the SDK returns it: text blocks, a stop reason and token usage."""
    content = [SimpleNamespace(type="text", text=text)] if text is not None else []
    usage = SimpleNamespace(input_tokens=tokens[0], output_tokens=tokens[1], cache_read_input_tokens=tokens[2])
    return SimpleNamespace(content=content, stop_reason=stop_reason, usage=usage, model=model, stop_details=None)


def _next(method, kwargs):
    CALLS.append((method, kwargs))
    if not SCRIPT:
        raise AssertionError(f"unexpected model call: {method} {kwargs.get('model')}")
    answer = SCRIPT.pop(0)
    if isinstance(answer, Exception):
        raise answer
    return answer


class _Stream:
    def __init__(self, message):
        self.message = message

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_final_message(self):
        return self.message


class _Messages:
    def create(self, **kwargs):
        return _next("create", kwargs)

    def stream(self, **kwargs):
        return _Stream(_next("stream", kwargs))


class Anthropic:
    def __init__(self, api_key=None):
        KEYS.append(api_key)
        self.messages = _Messages()
