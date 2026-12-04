import hashlib
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from functools import partial

import pytest
from freezegun import freeze_time

from itsdangerous.exc import BadPayload
from itsdangerous.exc import BadSignature
from itsdangerous.exc import BadTimeSignature
from itsdangerous.exc import SignatureExpired
from itsdangerous.signer import Signer
from itsdangerous.timed import TimedSerializer
from itsdangerous.timed import TimestampSigner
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

    def test_refresh_issues_new_timestamp(self, signer, ts, freeze):
        signed = signer.sign("value")
        freeze.tick(timedelta(seconds=5))
        refreshed = signer.refresh(signed, max_age=10)

        assert refreshed != signed
        assert signer.unsign(refreshed, max_age=10, return_timestamp=True) == (
            b"value",
            ts + timedelta(seconds=5),
        )

    def test_refresh_younger_than_min_age_returns_same_value(self, signer, freeze):
        signed = signer.sign("value")
        freeze.tick(timedelta(seconds=5))

        assert signer.refresh(signed, max_age=10, min_age=10) == signed

    def test_refresh_older_than_min_age_issues_new_timestamp(self, signer, ts, freeze):
        signed = signer.sign("value")
        freeze.tick(timedelta(seconds=11))
        refreshed = signer.refresh(signed, max_age=20, min_age=10)

        assert refreshed != signed
        assert signer.unsign(refreshed, max_age=20, return_timestamp=True) == (
            b"value",
            ts + timedelta(seconds=11),
        )

    def test_refresh_expired(self, signer, freeze):
        signed = signer.sign("value")
        freeze.tick(timedelta(seconds=11))

        with pytest.raises(SignatureExpired):
            signer.refresh(signed, max_age=10)

    def test_refresh_bad_signature(self, signer):
        signed = signer.sign("my string").replace(b"my", b"other", 1)

        with pytest.raises(BadTimeSignature):
            signer.refresh(signed, max_age=10)

    def test_refresh_uses_newest_key(self):
        signer = TimestampSigner(["old", "new"])
        signed = TimestampSigner("old").sign("value")
        refreshed = signer.refresh(signed, max_age=10)

        assert TimestampSigner("new").unsign(refreshed, max_age=10) == b"value"

        with pytest.raises(BadSignature):
            TimestampSigner("old").unsign(refreshed, max_age=10)

    @pytest.mark.parametrize("as_text", [False, True])
    def test_refresh_input_type(self, signer, as_text):
        signed = signer.sign("value")

        if as_text:
            signed = signed.decode()

        refreshed = signer.refresh(signed, max_age=10)

        assert signer.unsign(refreshed, max_age=10) == b"value"

    @pytest.mark.parametrize("as_text", [False, True])
    def test_refresh_min_age_returns_original_input(self, signer, freeze, as_text):
        signed = signer.sign("value")

        if as_text:
            signed = signed.decode()

        freeze.tick(timedelta(seconds=5))

        assert signer.refresh(signed, max_age=10, min_age=10) == signed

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

    def test_return_payload(self, serializer, value, ts):
        signed = serializer.dumps(value)
        assert serializer.loads(signed, return_timestamp=True) == (value, ts)

    def test_refresh_issues_new_timestamp(self, serializer, value, ts, freeze):
        signed = serializer.dumps(value)
        freeze.tick(timedelta(seconds=5))
        refreshed = serializer.refresh(signed, max_age=10)

        assert refreshed != signed
        assert serializer.loads(refreshed, max_age=10) == value
        assert serializer.loads(refreshed, max_age=10, return_timestamp=True) == (
            value,
            ts + timedelta(seconds=5),
        )

    def test_refresh_younger_than_min_age_returns_same_value(
        self, serializer, value, freeze
    ):
        signed = serializer.dumps(value)
        freeze.tick(timedelta(seconds=5))

        assert serializer.refresh(signed, max_age=10, min_age=10) == signed

    def test_refresh_older_than_min_age_issues_new_timestamp(
        self, serializer, value, ts, freeze
    ):
        signed = serializer.dumps(value)
        freeze.tick(timedelta(seconds=11))
        refreshed = serializer.refresh(signed, max_age=20, min_age=10)

        assert refreshed != signed
        assert serializer.loads(refreshed, max_age=20, return_timestamp=True) == (
            value,
            ts + timedelta(seconds=11),
        )

    def test_refresh_expired(self, serializer, value, freeze):
        signed = serializer.dumps(value)
        freeze.tick(timedelta(seconds=11))

        with pytest.raises(SignatureExpired):
            serializer.refresh(signed, max_age=10)

    def test_refresh_bad_payload(self, serializer):
        signed = serializer.make_signer().sign(b"not json")

        with pytest.raises(BadPayload):
            serializer.refresh(signed, max_age=10)

    def test_refresh_uses_salt_and_signer_kwargs(self, value):
        serializer = TimedSerializer(
            "secret",
            salt="custom salt",
            signer_kwargs={"digest_method": hashlib.sha256},
        )
        signed = serializer.dumps(value)
        refreshed = serializer.refresh(signed, max_age=10)

        assert serializer.loads(refreshed, max_age=10) == value

        other = TimedSerializer(
            "secret",
            salt="other salt",
            signer_kwargs={"digest_method": hashlib.sha256},
        )

        with pytest.raises(BadSignature):
            other.loads(refreshed, max_age=10)

    def test_refresh_uses_newest_key(self, value):
        signed = TimedSerializer("old", salt="custom salt").dumps(value)
        serializer = TimedSerializer(["old", "new"], salt="custom salt")
        refreshed = serializer.refresh(signed, max_age=10)

        assert (
            TimedSerializer("new", salt="custom salt").loads(refreshed, max_age=10)
            == value
        )

        with pytest.raises(BadSignature):
            TimedSerializer("old", salt="custom salt").loads(refreshed, max_age=10)
