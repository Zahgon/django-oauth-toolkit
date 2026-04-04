from oauthlib.common import UNICODE_ASCII_CHARACTER_SET
from oauthlib.common import generate_client_id as oauthlib_generate_client_id

from .settings import oauth2_settings


class BaseHashGenerator:
    """
    All generators should extend this class overriding `.hash()` method.
    """

    def hash(self):
        raise NotImplementedError()


class ClientIdGenerator(BaseHashGenerator):
    def hash(self):
        """
        Generate a client_id for Basic Authentication scheme without colon char
        as in https://rfc-editor.org/rfc/rfc2617.html#section-2
        """
        pass


class ClientSecretGenerator(BaseHashGenerator):
    def hash(self):
        pass


def generate_client_id():
    """
    Generate a suitable client id
    """
    pass


def generate_client_secret():
    """
    Generate a suitable client secret
    """
    pass
