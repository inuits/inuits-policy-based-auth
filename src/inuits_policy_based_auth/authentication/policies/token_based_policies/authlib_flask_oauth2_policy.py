import base64
import json
import requests

from abc import ABC
from authlib.integrations.flask_oauth2 import ResourceProtector
from authlib.oauth2 import OAuth2Error
from authlib.oauth2.rfc6750 import BearerTokenValidator, InvalidTokenError
from inuits_policy_based_auth.authentication.base_authentication_policy import (
    BaseAuthenticationPolicy,
)
from joserfc import jwt
from joserfc.errors import ClaimError, DecodeError
from joserfc.jwk import RSAKey
from joserfc.jwt import JWTClaimsRegistry
from logging import Logger
from time import time
from werkzeug.exceptions import Unauthorized


class AuthlibFlaskOauth2Policy(BaseAuthenticationPolicy):
    """
    An authentication policy that uses Authlib Flask OAuth2 to do token-based
    authentication.

    Parameters:
    -----------
    logger : Logger
        Logger object for logging authentication events and errors.
    token_schema : dict
        Dict containing mappings between property <-> path.to.that.property.in.token.
    static_issuer : str, optional
        A string representing the issuer of the JWT. This parameter is required
        if remote token validation is not enabled.
    static_public_key : str, optional
        A string representing the public key used to verify the signature of the
        JWT. This parameter is required if remote token validation is not enabled.
    allowed_issuers : List[str], optional
        A list of token issuers whose tokens are allowed. If this parameter is not
        passed or the list is empty, all issuers are allowed.
    allow_anonymous_users : bool, optional
        A bool about whether anonymous users are allowed to do requests.
    **kwargs : dict
        Any additional keyword arguments to be passed to the JWTValidator constructor.
    """

    def __init__(
        self,
        logger: Logger,
        token_schema: dict,
        static_issuer=None,
        static_public_key=None,
        allowed_issuers=None,
        allow_anonymous_users=False,
        **kwargs,
    ):
        validator = JWTValidator(
            logger,
            static_issuer,
            static_public_key,
            allowed_issuers,
            **kwargs,
        )
        resource_protector = ResourceProtector()
        resource_protector.register_token_validator(validator)
        self._resource_protector = resource_protector

        self._logger = logger
        self._token_schema = token_schema
        self._allow_anonymous_users = allow_anonymous_users

    def authenticate(self, user_context, _):
        """
        Authenticate the user based on the token in the user context.

        Parameters:
        -----------
        user_context : UserContext
            The context of the user requesting authentication.
        request_context : RequestContext
            The context of the request.

        Returns:
        --------
        UserContext
            The user context with the authenticated user details added.

        Raises:
        -------
        Unauthorized
            If the authentication fails.
        """

        if user_context.auth_objects.get("api_key"):
            return user_context

        try:
            token = self._resource_protector.acquire_token()
            user_context.auth_objects.add_key_value_pair("token", token.claims)
            flattened_token = user_context.flatten_auth_object(token.claims)

            user_context.id = flattened_token[self._token_schema["id"]]
            user_context.email = flattened_token.get(
                self._token_schema.get("email", ""), ""
            ).lower()
            user_context.preferred_username = flattened_token.get(
                self._token_schema.get("preferred_username", ""), ""
            ).lower()
            return user_context
        except (InvalidTokenError, ValidatorException) as error:
            raise Unauthorized(str(error))
        except OAuth2Error as error:
            if self._allow_anonymous_users:
                return user_context
            else:
                raise Unauthorized(str(error))


class JWTTokenWrapper:
    def __init__(self, token):
        self.claims = token.claims
        self.header = token.header
        self._data = token.claims

    def is_expired(self):
        exp = self.claims.get("exp")
        return exp and time() > exp

    def is_revoked(self):
        return False

    def get_client_id(self):
        return self.claims.get("azp")

    def get_scope(self):
        return self.claims.get("scope", "")

    def items(self):
        return self._data.items()

    def get(self, key, default=None):
        return self._data.get(key, default)

    def __getitem__(self, key):
        return self._data[key]

    def __contains__(self, key):
        return key in self._data

    def __iter__(self):
        return iter(self._data)


class JWTValidator(BearerTokenValidator, ABC):
    """
    Validator for JSON Web Tokens (JWT).

    This class inherits from BearerTokenValidator and validates tokens of type "bearer".
    It also has the ability to perform remote token validation by checking against an
    OpenID Connect provider.

    Parameters:
    -----------
    logger : Logger
        An instance of a logger object to be used for logging.
    static_issuer : str, optional
        A string representing the issuer of the JWT. This parameter is required
        if remote token validation is not enabled.
    static_public_key : str, optional
        A string representing the public key used to verify the signature of the
        JWT. This parameter is required if remote token validation is not enabled.
    allowed_issuers : List[str], optional
        A list of token issuers whose tokens are allowed. If this parameter is not
        passed or the list is empty, all issuers are allowed.
    **kwargs : dict
        Additional keyword arguments to be passed to the parent class.

    Attributes:
    -----------
    TOKEN_TYPE : str
        A string representing the token type that this validator is responsible for.
        Always "bearer".

    Methods:
    --------
    authenticate_token(token_string: str) -> Optional[JWTBearerToken]:
        Authenticates a JWT token and returns a JWTBearerToken object if successful. If
        authentication fails, None is returned.

    Private Methods:
    ----------------
    __get_issuer_from_token_string(token_string: str) -> Optional[str]:
        Extracts the issuer from a JWT token without verifying the signature.

    __get_jwks_from_issuer(issuer: str) -> dict:
        Retrieves JWKS from the issuer to be used to validate the token.
    """

    TOKEN_TYPE = "bearer"

    def __init__(
        self,
        logger,
        static_issuer,
        static_public_key,
        allowed_issuers,
        allowed_client_ids=None,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.logger = logger
        self.static_issuer = static_issuer
        self.static_public_key = static_public_key
        self.allowed_issuers = allowed_issuers
        self.allowed_client_ids = allowed_client_ids
        self.jwks_cache = {}

    def __decode_token(self, token_string, jwks):
        try:
            claims_requests = JWTClaimsRegistry(
                exp={"essential": True},
                azp={"essential": True},
                sub={"essential": True},
            )
            token = jwt.decode(token_string, RSAKey.import_key(jwks))
            claims_requests.validate(token.claims)
            return JWTTokenWrapper(token)
        except (ClaimError, DecodeError):
            return None

    def __get_jwks(self, issuer):
        if issuer == self.static_issuer:
            jwks = f"-----BEGIN PUBLIC KEY-----\n{self.static_public_key}\n-----END PUBLIC KEY-----"
        elif issuer in self.jwks_cache and self.jwks_cache[issuer] is not None:
            jwks = self.jwks_cache[issuer]
        else:
            jwks = self.__get_jwks_from_issuer(issuer)
            self.jwks_cache[issuer] = jwks
        return jwks

    def authenticate_token(self, token_string):
        """
        Authenticate a JWT token and return a JWTBearerToken object if successful.

        Parameters:
        -----------
        token_string : str
            A string representing the JWT token to be authenticated.

        Returns:
        --------
        Optional[JWTBearerToken]
            If authentication is successful, returns a JWTBearerToken object containing
            the decoded JWT claims. If authentication fails, None is returned.
        """
        issuer = self.__get_issuer_from_token_string(token_string)
        if not self.allowed_issuers:
            raise ValidatorException(f"No allowed issuers configured")
        elif issuer not in self.allowed_issuers:
            raise ValidatorException(f"Issuer {issuer} not allowed")
        jwks = self.__get_jwks(issuer)
        token = self.__decode_token(token_string, jwks)
        if not token:
            self.jwks_cache[issuer] = None
            jwks = self.__get_jwks(issuer)
            token = self.__decode_token(token_string, jwks)
        if token and self.allowed_client_ids:
            client_id = token.get_client_id()
            if not self.__is_allowed_client(client_id):
                raise ValidatorException(f"Client {client_id} not allowed")
        return token

    def __is_allowed_client(self, client_id):
        # An entry ending in "*" allows every client id that starts with it.
        return any(
            client_id == allowed
            or (
                len(allowed) > 1
                and allowed.endswith("*")
                and isinstance(client_id, str)
                and client_id.startswith(allowed[:-1])
            )
            for allowed in self.allowed_client_ids
        )

    @staticmethod
    def __get_issuer_from_token_string(token_string):
        # Adding "=="  is necessary for correct base64 padding
        try:
            payload = f'{token_string.split(".")[1]}=='
            decoded = json.loads(base64.urlsafe_b64decode(payload.encode("utf-8")))
            return decoded.get("iss")
        except (IndexError, ValueError, AttributeError):
            raise ValidatorException("Malformed token: not a JWT")

    @staticmethod
    def __get_jwks_from_issuer(issuer):
        req = requests.get(f"{issuer}/.well-known/openid-configuration")
        if req.status_code != 200:
            raise ValidatorException(
                f"Failed to get issuer's OpenID configuration: {req.text.strip()}"
            )
        jwks_url = req.json()["jwks_uri"]
        req = requests.get(jwks_url)
        if req.status_code != 200:
            raise ValidatorException(f"Failed to get issuer's JWKS: {req.text.strip()}")
        return req.json()["keys"]


class ValidatorException(Exception):
    def __init__(self, message):
        super().__init__(message)
