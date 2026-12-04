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

To extend a token's lifetime, use :meth:`TimestampSigner.refresh`. It
validates the signature and age like :meth:`~TimestampSigner.unsign`, then
returns a new value with a fresh timestamp. The new value is signed with the
signer's newest secret key.

Pass ``min_age`` to avoid re-issuing the token until it is at least that many
seconds old. If the token is younger, the original value is returned
unchanged.

.. code-block:: python

    string = s.sign("foo")
    s.refresh(string, max_age=60)

    # Refresh at most once every 10 seconds.
    s.refresh(string, max_age=60, min_age=10)

For a serialized token, use :meth:`TimedSerializer.refresh`. It validates the
token and issues a new one using the serializer's salt and signer
configuration, without requiring the caller to load and dump the payload.

.. code-block:: python

    from itsdangerous import TimedSerializer

    serializer = TimedSerializer("secret-key")
    token = serializer.dumps({"user_id": 42})
    token = serializer.refresh(token, max_age=3600, min_age=60)

.. autoclass:: TimestampSigner
    :members:

.. autoclass:: TimedSerializer
    :members:
