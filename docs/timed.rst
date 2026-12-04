.. module:: itsdangerous.timed

Signing With Timestamps
=======================

If you want to expire signatures you can use the
:class:`TimestampSigner` class which adds timestamp information and
signs it. On unsigning you can validate that the timestamp is not older
than a given age.

.. code-block:: python

    from itsdangerous import TimestampSigner
    s = TimestampSigner('secret-key')
    string = s.sign('foo')

.. code-block:: python

    s.unsign(string, max_age=5)
    Traceback (most recent call last):
      ...
    itsdangerous.exc.SignatureExpired: Signature age 15 > 5 seconds

To check the remaining lifetime without raising for an expired signature, use
:meth:`TimestampSigner.remaining`. It returns the number of seconds until the
signature reaches the given ``max_age``, or a negative value once ``max_age``
has passed. A return value of zero means the signature has reached ``max_age``.

.. code-block:: python

    string = s.sign("foo")
    s.remaining(string, max_age=10)
    10

    # After 10 seconds:
    s.remaining(string, max_age=10)
    0

    # After 11 seconds:
    s.remaining(string, max_age=10)
    -1

To extend the lifetime of a valid token, use
:meth:`TimestampSigner.refresh`. This verifies the signature and ``max_age``
before signing the same payload with a fresh timestamp and the newest secret
key. If ``min_age`` is set, tokens younger than that age are returned unchanged
so that refreshing on every request does not re-issue a token every time.

.. code-block:: python

    refreshed = s.refresh(string, max_age=3600, min_age=300)

:class:`TimedSerializer` provides the same operation for serialized tokens. It
uses the serializer's salt and signer configuration, and does not require the
caller to deserialize and re-serialize the payload.

.. code-block:: python

    from itsdangerous import TimedSerializer

    serializer = TimedSerializer("secret-key", salt="session")
    token = serializer.dumps({"user_id": 42})
    token = serializer.refresh(token, max_age=3600, min_age=300)

.. autoclass:: TimestampSigner
    :members:

.. autoclass:: TimedSerializer
    :members:
