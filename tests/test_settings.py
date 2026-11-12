import logging

import pytest

from dropperurls.settings import (
    config_bool,
    config_fingerprint,
    config_float,
    config_int,
    config_list,
    config_str,
    param_bool,
    param_choice,
    param_int,
)


class Log:
    def __init__(self):
        self.warnings: list[str] = []

    def warning(self, msg, *args):
        self.warnings.append(msg % args)


@pytest.mark.parametrize(
    ("value", "expected", "warns"),
    [
        (5, 5, 0),
        ("7", 7, 0),
        (5.0, 5, 0),
        ("abc", 10, 1),
        (None, 10, 1),
        (True, 10, 1),
        (["1"], 10, 1),
        (2.5, 10, 1),
        (float("nan"), 10, 1),
        (-3, 1, 1),
        (10**12, 100, 1),
    ],
)
def test_config_int(value, expected, warns):
    log = Log()
    assert config_int({"n": value}, "n", 10, 1, 100, log) == expected
    assert len(log.warnings) == warns
    assert all("n" in w for w in log.warnings)


def test_missing_key_uses_default_silently():
    log = Log()
    assert config_int({}, "n", 10, 1, 100, log) == 10
    assert config_float({}, "f", 1.5, 0, 2, log) == 1.5
    assert config_bool({}, "b", True, log) is True
    assert config_str({}, "s", "x", log) == "x"
    assert config_list({}, "l", ["a"], log) == ["a"]
    assert log.warnings == []


def test_config_float():
    log = Log()
    assert config_float({"f": "0.5"}, "f", 1.0, 0.0, 2.0, log) == 0.5
    assert config_float({"f": 99}, "f", 1.0, 0.0, 2.0, log) == 2.0
    assert config_float({"f": "inf"}, "f", 1.0, 0.0, 2.0, log) == 1.0
    assert config_float({"f": None}, "f", 1.0, 0.0, 2.0, log) == 1.0
    assert len(log.warnings) == 3


@pytest.mark.parametrize(
    ("value", "expected"),
    [(True, True), (False, False), ("true", True), ("False", False), (" 1 ", True), ("0", False)],
)
def test_config_bool_accepts(value, expected):
    log = Log()
    assert config_bool({"b": value}, "b", not expected, log) is expected
    assert log.warnings == []


@pytest.mark.parametrize("value", ["yes", 1, None, []])
def test_config_bool_bad_value_uses_default(value):
    log = Log()
    assert config_bool({"b": value}, "b", True, log) is True
    assert len(log.warnings) == 1


def test_config_str():
    log = Log()
    assert config_str({"s": "  hi "}, "s", "d", log) == "hi"
    assert config_str({"s": "   "}, "s", "d", log) == "d"
    assert config_str({"s": 5}, "s", "d", log) == "d"
    assert len(log.warnings) == 1


def test_config_list():
    log = Log()
    assert config_list({"l": "a, b,,c "}, "l", [], log) == ["a", "b", "c"]
    assert config_list({"l": [" a ", "", "b"]}, "l", [], log) == ["a", "b"]
    assert config_list({"l": 5}, "l", ["d"], log) == ["d"]
    assert config_list({"l": ["a", 1]}, "l", ["d"], log) == ["d"]
    assert len(log.warnings) == 2


def test_default_list_is_a_copy():
    default = ["a"]
    config_list({}, "l", default, None).append("b")
    assert default == ["a"]


def test_secret_value_never_logged():
    log = Log()
    assert config_int({"api_key": "s3cret-value"}, "api_key", 3, 1, 5, log) == 3
    assert log.warnings and "s3cret-value" not in log.warnings[0]
    assert "api_key" in log.warnings[0]


def test_log_may_be_a_real_logger_or_none(caplog):
    with caplog.at_level(logging.WARNING):
        assert config_int({"n": "x"}, "n", 1, 0, 2, logging.getLogger("t")) == 1
    assert "n" in caplog.text
    assert config_int({"n": "x"}, "n", 1, 0, 2, None) == 1


class FakeRequest:
    def __init__(self, params):
        self.params = params

    def get_param(self, name):
        return self.params[name]


def test_param_helpers_take_request_or_value():
    request = FakeRequest({"depth": "3", "flag": "true", "huge": 10**9})
    assert param_int(request, "depth", 6, 0, 10) == 3
    assert param_int(request, "huge", 6, 0, 10) == 10
    assert param_int(request, "missing", 6, 0, 10) == 6
    assert param_int("junk", "depth", 6, 0, 10) == 6
    assert param_int(-4, "depth", 6, 0, 10) == 0
    assert param_bool(request, "flag", False) is True
    assert param_bool(request, "missing", True) is True
    assert param_bool(None, "flag", False) is False


def test_param_choice():
    assert param_choice("fast", ("fast", "deep"), "deep") == "fast"
    assert param_choice("other", ("fast", "deep"), "deep") == "deep"
    assert param_choice(None, ("fast", "deep"), "deep") == "deep"


def test_fingerprint_shape_and_stability():
    config = {"max_markers": 100, "mode": "a"}
    assert config_fingerprint(config) == config_fingerprint(dict(reversed(list(config.items()))))
    assert config_fingerprint(config).startswith("cfg-") and len(config_fingerprint(config)) == 16


def test_fingerprint_changes_with_setting_not_with_secrets():
    base = {"max_markers": 100, "api_key": "one", "nested": {"token": "a", "depth": 1}}
    assert config_fingerprint(base) != config_fingerprint({**base, "max_markers": 101})
    assert config_fingerprint(base) != config_fingerprint({**base, "nested": {"token": "a", "depth": 2}})
    secrets_changed = {"max_markers": 100, "api_key": "two", "nested": {"token": "b", "depth": 1}}
    assert config_fingerprint(base) == config_fingerprint(secrets_changed)
    for key in ("API-KEY", "Password", "client_secret", "auth_header", "credentials", "apikey", "passwd"):
        assert config_fingerprint({"x": 1, key: "a"}) == config_fingerprint({"x": 1, key: "b"}), key
