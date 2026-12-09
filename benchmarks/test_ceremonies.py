"""
Benchmarks of the WebAuthn ceremonies that every visitor of the site goes through:
generating options, then verifying the browser's response, for registration and
authentication.
"""

import json

import pytest
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import CredentialDeviceType

from homepage.models import WebAuthnCredential
from homepage.services import AuthenticationService, CredentialService, RegistrationService

import fixtures

USERNAME = "mmiller"
CACHE_KEY = "benchmark-session"

# (algorithms requested in the registration options, credential ID, challenges, responses)
CEREMONIES = {
    "es256": (
        ["es256"],
        fixtures.ES256_REGISTRATION_CHALLENGE,
        fixtures.ES256_REGISTRATION_RESPONSE,
        fixtures.ES256_AUTHENTICATION_CHALLENGE,
        fixtures.ES256_AUTHENTICATION_RESPONSE,
    ),
    "mldsa44": (
        ["mldsa44"],
        fixtures.MLDSA44_REGISTRATION_CHALLENGE,
        fixtures.MLDSA44_REGISTRATION_RESPONSE,
        fixtures.MLDSA44_AUTHENTICATION_CHALLENGE,
        fixtures.MLDSA44_AUTHENTICATION_RESPONSE,
    ),
}


def make_credentials(count: int, username: str = USERNAME) -> list:
    return [
        WebAuthnCredential(
            id=bytes_to_base64url(i.to_bytes(32, "big")),
            public_key=fixtures.ES256_PUBLIC_KEY,
            username=username,
            sign_count=i,
            is_discoverable_credential=True,
            device_type=CredentialDeviceType.MULTI_DEVICE,
            backed_up=True,
            transports=None,
            aaguid="00000000-0000-0000-0000-000000000000",
        )
        for i in range(count)
    ]


def registration_service_with_options(redis, algorithms, challenge) -> RegistrationService:
    """
    Store registration options whose challenge matches the static response
    """
    service = RegistrationService(redis=redis)
    options = service.generate_registration_options(
        username=USERNAME,
        attestation="none",
        attachment="all",
        user_verification="preferred",
        algorithms=algorithms,
        existing_credentials=[],
        discoverable_credential="preferred",
        hints=[],
    )
    options.challenge = base64url_to_bytes(challenge)
    service._save_options(username=USERNAME, options=options)
    return service


@pytest.mark.parametrize("existing_credentials", [0, 10])
@pytest.mark.benchmark
def test_generate_registration_options(benchmark, in_memory_redis, existing_credentials):
    service = RegistrationService(redis=in_memory_redis)
    credentials = make_credentials(existing_credentials)

    @benchmark
    def _():
        service.generate_registration_options(
            username=USERNAME,
            attestation="direct",
            attachment="all",
            user_verification="preferred",
            algorithms=["ed25519", "es256", "rs256", "mldsa44", "mldsa65", "mldsa87"],
            existing_credentials=credentials,
            discoverable_credential="preferred",
            hints=["client-device", "security-key", "hybrid"],
        )


@pytest.mark.parametrize("algorithm", list(CEREMONIES))
@pytest.mark.benchmark
def test_verify_registration_response(benchmark, in_memory_redis, algorithm):
    algorithms, reg_challenge, reg_response, _, _ = CEREMONIES[algorithm]
    service = registration_service_with_options(in_memory_redis, algorithms, reg_challenge)
    # Verification consumes the stored options, so put them back before each round
    stored_options = in_memory_redis.retrieve(key=USERNAME)

    def setup(**kwargs):
        in_memory_redis.store(key=USERNAME, value=stored_options)

    kwargs = {"username": USERNAME, "response": reg_response}
    # The first verification pays one-time costs, such as loading crypto backends
    setup()
    service.verify_registration_response(**kwargs)

    verification, _ = benchmark.pedantic(
        service.verify_registration_response,
        kwargs=kwargs,
        setup=setup,
    )
    assert bytes_to_base64url(verification.credential_id) == reg_response["id"]


@pytest.mark.parametrize("existing_credentials", [1, 64])
@pytest.mark.benchmark
def test_generate_authentication_options(benchmark, in_memory_redis, existing_credentials):
    service = AuthenticationService()
    service.redis = in_memory_redis
    credentials = make_credentials(existing_credentials)

    @benchmark
    def _():
        service.generate_authentication_options(
            cache_key=CACHE_KEY,
            user_verification="preferred",
            existing_credentials=credentials,
        )


@pytest.mark.parametrize("algorithm", list(CEREMONIES))
@pytest.mark.benchmark
def test_verify_authentication_response(benchmark, in_memory_redis, algorithm):
    algorithms, reg_challenge, reg_response, auth_challenge, auth_response = CEREMONIES[algorithm]

    # Register the credential first to get its public key and sign count
    reg_service = registration_service_with_options(in_memory_redis, algorithms, reg_challenge)
    verification, _ = reg_service.verify_registration_response(
        username=USERNAME, response=reg_response
    )
    credential_service = CredentialService()
    credential_service.redis = in_memory_redis
    credential = credential_service.store_credential(username=USERNAME, verification=verification)

    service = AuthenticationService()
    service.redis = in_memory_redis
    options = service.generate_authentication_options(
        cache_key=CACHE_KEY, user_verification="preferred", existing_credentials=[credential]
    )
    options.challenge = base64url_to_bytes(auth_challenge)
    service._save_options(cache_key=CACHE_KEY, options=options)
    stored_options = in_memory_redis.retrieve(key=CACHE_KEY)

    def setup(**kwargs):
        in_memory_redis.store(key=CACHE_KEY, value=stored_options)

    kwargs = {
        "cache_key": CACHE_KEY,
        "existing_credential": credential,
        "response": auth_response,
    }
    # The first verification pays one-time costs, such as loading crypto backends
    setup()
    service.verify_authentication_response(**kwargs)

    result = benchmark.pedantic(
        service.verify_authentication_response,
        kwargs=kwargs,
        setup=setup,
    )
    assert result.username == USERNAME


@pytest.mark.parametrize("stored_credentials", [100, 1000])
@pytest.mark.benchmark
def test_retrieve_credentials_by_username(benchmark, in_memory_redis, stored_credentials):
    # Credentials of every user live in the same Redis database, so a lookup scans them all
    service = CredentialService()
    service.redis = in_memory_redis
    for i, credential in enumerate(make_credentials(stored_credentials, username="someone")):
        if i % 10 == 0:
            credential.username = USERNAME
        in_memory_redis.store(key=credential.id, value=json.dumps(credential.to_json()))

    credentials = benchmark(service.retrieve_credentials_by_username, username=USERNAME)
    assert len(credentials) == stored_credentials // 10
