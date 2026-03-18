import abc
import base64
import hashlib
import json
import random

try:
    from cryptography.fernet import Fernet, MultiFernet
except ImportError:
    MultiFernet = Fernet = None


class SerializerDoesNotExist(KeyError):
    """The requested serializer was not found."""


class BaseMessageSerializer(abc.ABC):

    def __init__(self, symmetric_encryption_keys=None, random_prefix_length=0, expiry=None):
        self.symmetric_encryption_keys = symmetric_encryption_keys
        self.random_prefix_length = random_prefix_length
        self.expiry = expiry
        self._fernet = None
        if symmetric_encryption_keys:
            self._setup_encryption(symmetric_encryption_keys)

    def _setup_encryption(self, symmetric_encryption_keys):
        """
        Set up Fernet encryption using the provided keys.
        """
        if Fernet is None:
            raise ImportError("cryptography package is required for encryption")
        
        # Handle single key or list of keys
        if isinstance(symmetric_encryption_keys, str):
            symmetric_encryption_keys = [symmetric_encryption_keys]
        
        fernet_keys = [self.make_fernet(key) for key in symmetric_encryption_keys]
        
        if len(fernet_keys) == 1:
            self._fernet = fernet_keys[0]
        else:
            self._fernet = MultiFernet(fernet_keys)

    def make_fernet(self, key):
        """
        Given a single encryption key, returns a Fernet instance using it.
        """
        if Fernet is None:
            raise ImportError("cryptography package is required for encryption")
        
        if isinstance(key, str):
            key = key.encode('utf-8')
        # Ensure the key is base64 encoded (Fernet requires base64-encoded keys)
        if isinstance(key, bytes):
            # Fernet constructor handles base64 automatically
            return Fernet(key)
        return key

    @abc.abstractmethod
    def as_bytes(self, message, *args, **kwargs):
        """Serialize message to bytes."""
        pass

    @abc.abstractmethod
    def from_bytes(self, message, *args, **kwargs):
        """Deserialize message from bytes."""
        pass

    def serialize(self, message):
        """
        Serializes message to a byte string.
        """
        # First, serialize the message to bytes using the subclass implementation
        message_bytes = self.as_bytes(message)
        
        # Add expiry timestamp if specified
        if self.expiry is not None:
            import time
            expiry_timestamp = time.time() + self.expiry
            # Prepend expiry as a header (4 bytes for timestamp)
            expiry_bytes = str(expiry_timestamp).encode('utf-8')
            message_bytes = expiry_bytes + b':' + message_bytes
        
        # Add random prefix if specified
        if self.random_prefix_length > 0:
            prefix = bytes(random.getrandbits(8) for _ in range(self.random_prefix_length))
            message_bytes = prefix + message_bytes
        
        # Encrypt if encryption is set up
        if self._fernet is not None:
            message_bytes = self._fernet.encrypt(message_bytes)
        
        return message_bytes

    def deserialize(self, message):
        """
        Deserializes from a byte string.
        """
        # Decrypt if encryption is set up
        if self._fernet is not None:
            message = self._fernet.decrypt(message)
        
        # Remove random prefix if specified
        if self.random_prefix_length > 0:
            message = message[self.random_prefix_length:]
        
        # Extract and validate expiry if present
        if self.expiry is not None:
            import time
            # Find the first colon which separates expiry from message
            colon_index = message.find(b':')
            if colon_index != -1:
                expiry_str = message[:colon_index].decode('utf-8')
                expiry_timestamp = float(expiry_str)
                current_time = time.time()
                
                if current_time > expiry_timestamp:
                    raise Exception("Message has expired")
                
                # Remove the expiry header from the message
                message = message[colon_index + 1:]
        
        # Deserialize the message bytes using the subclass implementation
        return self.from_bytes(message)


class MissingSerializer(BaseMessageSerializer):
    exception = None

    def __init__(self, *args, **kwargs):
        raise self.exception


class JSONSerializer(BaseMessageSerializer):
    # json module by default always produces str while loads accepts bytes
    # thus we must force bytes conversion
    # we use UTF-8 since it is the recommended encoding for interoperability
    # see https://docs.python.org/3/library/json.html#character-encodings
    def as_bytes(self, message, *args, **kwargs):
        message = json.dumps(message, *args, **kwargs)
        return message.encode("utf-8")

    from_bytes = staticmethod(json.loads)


# code ready for a future in which msgpack may become an optional dependency
try:
    import msgpack
except ImportError as exc:

    class MsgPackSerializer(MissingSerializer):
        exception = exc

else:

    class MsgPackSerializer(BaseMessageSerializer):
        as_bytes = staticmethod(msgpack.packb)
        from_bytes = staticmethod(msgpack.unpackb)


class SerializersRegistry:
    """
    Serializers registry inspired by that of ``django.core.serializers``.
    """

    def __init__(self):
        self._registry = {}

    def register_serializer(self, format, serializer_class):
        """
        Register a new serializer for given format
        """
        assert isinstance(serializer_class, type) and (
            issubclass(serializer_class, BaseMessageSerializer)
            or (
                hasattr(serializer_class, "serialize")
                and hasattr(serializer_class, "deserialize")
            )
        ), """
            `serializer_class` should be a class which implements `serialize` and `deserialize` method
            or a subclass of `channels_redis.serializers.BaseMessageSerializer`
        """

        self._registry[format] = serializer_class

    def get_serializer(self, format, *args, **kwargs):
        try:
            serializer_class = self._registry[format]
        except KeyError:
            raise SerializerDoesNotExist(format)

        return serializer_class(*args, **kwargs)


registry = SerializersRegistry()
registry.register_serializer("json", JSONSerializer)
registry.register_serializer("msgpack", MsgPackSerializer)
