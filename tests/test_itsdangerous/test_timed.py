import hashlib
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from functools import partial

import pytest
from freezegun import freeze_time

from itsdangerous.encoding import base64_encode
from itsdangerous.exc import BadPayload
from itsdangerous.exc import BadSignature
from itsdangerous.exc import BadTimeSignature
from itsdangerous.exc import SignatureExpired
from itsdangerous.signer import Signer
from itsdangerous.timed import TimedSerializer
from itsdangerous.timed import TimestampSigner
from itsdangerous.url_safe import URLSafeSerializerMixin
from test_itsdangerous.test_serializer import TestSerializer
from test_itsdangerous.test_signer import TestSigner


class FreezeMixin:
    @pytest.fixture()
    def ts(self):
        return datetime(2011, 6, 24, 0, 9, 5, tzinfo=timezone.utc)

    @pytest.fixture(autouse=True)
    def freeze(self, ts):
        with freeze_time(ts) as ft:
            yield ft


class TestTimestampSigner(FreezeMixin, TestSigner):
    @pytest.fixture()
    def signer_factory(self):
        return partial(TimestampSigner, secret_key="secret-key")

    def test_expires_after_max_age(self, signer, ts, freeze):
        """Reject signed values older than max_age, without a grace period."""
        signed = signer.sign("value")
        freeze.tick()
        assert signer.unsign(signed, max_age=10) == b"value"
        freeze.tick(timedelta(seconds=10))

        with pytest.raises(SignatureExpired) as exc_info:
            signer.unsign(signed, max_age=10)

        assert exc_info.value.date_signed == ts

    def test_remaining_counts_down_to_max_age(self, signer, freeze):
        """Return zero at max_age and a negative value after it passes."""
        signed = signer.sign("value")
        assert signer.remaining(signed, max_age=10) == 10

        freeze.tick(timedelta(seconds=10))
        assert signer.remaining(signed, max_age=10) == 0

        freeze.tick()
        assert signer.remaining(signed, max_age=10) == -1

    def test_remaining_rejects_invalid_signature(self, signer):
        """Validate the signature instead of returning a remaining lifetime."""
        signed = signer.sign("my string").replace(b"my", b"other", 1)

        with pytest.raises(BadTimeSignature):
            signer.remaining(signed, max_age=10)

    @pytest.mark.parametrize("input_type", (str, bytes))
    def test_refresh(self, signer, freeze, ts, input_type):
        """Sign the original payload with a fresh timestamp."""
        signed = signer.sign("value")
        original = signed.decode() if input_type is str else signed
        freeze.tick()

        refreshed = signer.refresh(original, max_age=10)

        assert refreshed != original
        assert signer.unsign(refreshed, max_age=10, return_timestamp=True) == (
            b"value",
            ts + timedelta(seconds=1),
        )

    @pytest.mark.parametrize("input_type", (str, bytes))
    def test_refresh_younger_than_min_age(self, signer, freeze, input_type):
        """Return the original input when the minimum age is not reached."""
        signed = signer.sign("value")
        original = signed.decode() if input_type is str else signed
        freeze.tick(timedelta(seconds=4))

        refreshed = signer.refresh(original, max_age=10, min_age=5)

        assert refreshed is original

    @pytest.mark.parametrize("age", (5, 6))
    def test_refresh_reaches_min_age(self, signer, freeze, ts, age):
        """Refresh a valid value once it reaches or passes the minimum age."""
        signed = signer.sign("value")
        freeze.tick(timedelta(seconds=age))

        refreshed = signer.refresh(signed, max_age=10, min_age=5)

        assert refreshed != signed
        assert signer.unsign(refreshed, return_timestamp=True) == (
            b"value",
            ts + timedelta(seconds=age),
        )

    def test_refresh_at_max_age(self, signer, freeze, ts):
        """Allow a value that has reached but not passed the maximum age."""
        signed = signer.sign("value")
        freeze.tick(timedelta(seconds=10))

        refreshed = signer.refresh(signed, max_age=10)

        assert signer.unsign(refreshed, max_age=10, return_timestamp=True) == (
            b"value",
            ts + timedelta(seconds=10),
        )

    def test_refresh_expired(self, signer, freeze, ts):
        """Reject an expired value instead of refreshing it."""
        signed = signer.sign("value")
        freeze.tick(timedelta(seconds=11))

        with pytest.raises(SignatureExpired) as exc_info:
            signer.refresh(signed, max_age=10)

        assert exc_info.value.date_signed == ts

    def test_refresh_bad_signature(self, signer):
        """Reject a changed value instead of refreshing it."""
        signed = signer.sign("my string").replace(b"my", b"other", 1)

        with pytest.raises(BadTimeSignature):
            signer.refresh(signed, max_age=10)

    def test_refresh_wrong_type(self, signer):
        """Do not swallow type errors from the unsign path."""
        with pytest.raises(TypeError):
            signer.refresh(None, max_age=10)

    def test_refresh_key_rotation(self, freeze):
        """Verify with old keys but refresh using the newest key."""
        old_signer = TimestampSigner("old")
        new_signer = TimestampSigner(["old", "new"])
        signed = old_signer.sign("value")
        freeze.tick()

        refreshed = new_signer.refresh(signed, max_age=10)

        assert TimestampSigner("new").unsign(refreshed, max_age=10) == b"value"
        with pytest.raises(BadTimeSignature):
            old_signer.unsign(refreshed)

    def test_return_timestamp(self, signer, ts):
        signed = signer.sign("value")
        assert signer.unsign(signed, return_timestamp=True) == (b"value", ts)

    def test_timestamp_missing(self, signer):
        other = Signer("secret-key")
        signed = other.sign("value")

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert "missing" in str(exc_info.value)
        assert exc_info.value.date_signed is None

    def test_malformed_timestamp(self, signer):
        other = Signer("secret-key")
        signed = other.sign(b"value.____________")

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert "Malformed" in str(exc_info.value)
        assert exc_info.value.date_signed is None

    def test_malformed_future_timestamp(self, signer):
        signed = b"value.TgPVoaGhoQ.AGBfQ6G6cr07byTRt0zAdPljHOY"

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert "Malformed" in str(exc_info.value)
        assert exc_info.value.date_signed is None

    def test_future_age(self, signer):
        signed = signer.sign("value")

        with freeze_time("1971-05-31"):
            with pytest.raises(SignatureExpired) as exc_info:
                signer.unsign(signed, max_age=10)

        assert isinstance(exc_info.value.date_signed, datetime)

    def test_sig_error_date_signed(self, signer):
        signed = signer.sign("my string").replace(b"my", b"other", 1)

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert isinstance(exc_info.value.date_signed, datetime)


class TestTimedSerializer(FreezeMixin, TestSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(TimedSerializer, secret_key="secret_key")

    def test_expires_after_max_age(self, serializer, value, ts, freeze):
        """Reject signed values older than max_age, without a grace period."""
        signed = serializer.dumps(value)
        freeze.tick()
        assert serializer.loads(signed, max_age=10) == value
        freeze.tick(timedelta(seconds=10))

        with pytest.raises(SignatureExpired) as exc_info:
            serializer.loads(signed, max_age=10)

        assert exc_info.value.date_signed == ts
        assert serializer.load_payload(exc_info.value.payload) == value

    @pytest.mark.parametrize("input_type", (str, bytes))
    def test_refresh_custom_salt(self, serializer_factory, value, freeze, input_type):
        """Refresh a serialized payload using the configured salt."""
        serializer = serializer_factory(salt="custom")
        signed = serializer.dumps(value)
        original = signed.encode() if input_type is bytes else signed
        freeze.tick()

        refreshed = serializer.refresh(original, max_age=10)

        assert refreshed != original
        assert serializer.loads(refreshed, max_age=10) == value
        with pytest.raises(BadSignature):
            serializer_factory(salt="other").loads(refreshed)

    def test_refresh_preserves_raw_payload(self, serializer, freeze):
        """Re-sign the original serialized bytes without re-serializing them."""
        raw_json = b'{ "id" : 42 }'
        raw_payload = (
            base64_encode(raw_json)
            if isinstance(serializer, URLSafeSerializerMixin)
            else raw_json
        )
        signed = serializer.make_signer().sign(raw_payload)
        freeze.tick()

        refreshed = serializer.refresh(signed, max_age=10)

        assert serializer.make_signer().unsign(refreshed) == raw_payload

    @pytest.mark.parametrize("input_type", (str, bytes))
    def test_refresh_younger_than_min_age(self, serializer, value, freeze, input_type):
        """Return the original serialized input below the minimum age."""
        signed = serializer.dumps(value)
        original = signed.encode() if input_type is bytes else signed
        freeze.tick(timedelta(seconds=4))

        refreshed = serializer.refresh(original, max_age=10, min_age=5)

        assert refreshed is original

    @pytest.mark.parametrize("age", (5, 6))
    def test_refresh_reaches_min_age(self, serializer, value, freeze, ts, age):
        """Refresh a serialized value at or beyond the minimum age."""
        signed = serializer.dumps(value)
        freeze.tick(timedelta(seconds=age))

        refreshed = serializer.refresh(signed, max_age=10, min_age=5)

        assert refreshed != signed
        assert serializer.loads(refreshed, return_timestamp=True) == (
            value,
            ts + timedelta(seconds=age),
        )

    def test_refresh_at_max_age(self, serializer, value, freeze, ts):
        """Allow a serialized value at the maximum age boundary."""
        signed = serializer.dumps(value)
        freeze.tick(timedelta(seconds=10))

        refreshed = serializer.refresh(signed, max_age=10)

        assert serializer.loads(refreshed, max_age=10, return_timestamp=True) == (
            value,
            ts + timedelta(seconds=10),
        )

    def test_refresh_key_rotation(self, value, freeze):
        """Refresh a serialized payload with the newest secret key."""
        old_serializer = TimedSerializer("old")
        new_serializer = TimedSerializer(["old", "new"])
        signed = old_serializer.dumps(value)
        freeze.tick()

        refreshed = new_serializer.refresh(signed, max_age=10)

        assert TimedSerializer("new").loads(refreshed, max_age=10) == value
        with pytest.raises(BadTimeSignature):
            old_serializer.loads(refreshed)

    def test_refresh_fallback_signer(self, value, freeze):
        """Verify a fallback configuration but sign with the primary one."""
        old_serializer = TimedSerializer(
            "old", signer_kwargs={"digest_method": hashlib.sha256}
        )
        new_serializer = TimedSerializer(
            ["old", "new"],
            signer_kwargs={"digest_method": hashlib.sha1},
            fallback_signers=[{"digest_method": hashlib.sha256}],
        )
        signed = old_serializer.dumps(value)
        freeze.tick()

        refreshed = new_serializer.refresh(signed, max_age=10)

        primary = TimedSerializer("new", signer_kwargs={"digest_method": hashlib.sha1})
        assert primary.loads(refreshed, max_age=10) == value
        with pytest.raises(BadTimeSignature):
            old_serializer.loads(refreshed)

    def test_refresh_expired(self, serializer, value, freeze):
        """Reject an expired serialized payload."""
        signed = serializer.dumps(value)
        freeze.tick(timedelta(seconds=11))

        with pytest.raises(SignatureExpired):
            serializer.refresh(signed, max_age=10)

    def test_refresh_bad_signature(self, serializer, value):
        """Reject a serialized payload with a bad signature."""
        signed = serializer.dumps(value)[:-1]

        with pytest.raises(BadSignature):
            serializer.refresh(signed, max_age=10)

    def test_refresh_bad_payload(self, serializer):
        """Validate the payload instead of only validating its signature."""
        signed = serializer.make_signer().sign(base64_encode(b"{"))

        with pytest.raises(BadPayload):
            serializer.refresh(signed, max_age=10)

    def test_refresh_wrong_type(self, serializer):
        """Do not swallow type errors from the loads path."""
        with pytest.raises(TypeError):
            serializer.refresh(None, max_age=10)

    def test_return_payload(self, serializer, value, ts):
        signed = serializer.dumps(value)
        assert serializer.loads(signed, return_timestamp=True) == (value, ts)
