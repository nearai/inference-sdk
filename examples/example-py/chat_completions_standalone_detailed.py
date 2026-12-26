import asyncio
import os

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    ChatCompletionOptions,
    ModelKey,
    VerifiedModelAttestation,
    create_chat_completion,
    create_pinned_tls_client,
    create_response_receipt,
    fetch_completion_signature,
    fetch_gateway_attestation,
    fetch_gateway_collateral,
    fetch_golden_measurements_catalog,
    fetch_model_attestations,
    fetch_model_collateral,
    verify_gateway_attestation,
    verify_golden_measurements,
    verify_model_attestation,
    verify_response,
)

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def main() -> None:
    api_key = os.environ['NEARAI_API_KEY']
    signing_algo = 'ed25519'

    # 1. Verify the deployment

    # 1.1 Verify the Gateway and pin its TLS key.
    fetched_gateway = await fetch_gateway_attestation(
        base_url=BASE_URL, signing_algo=signing_algo
    )
    gateway_collateral = await fetch_gateway_collateral(
        fetched_gateway.attestation, fetched_gateway.client_binding
    )

    # Check the report locally against the nonce we sent and the TLS key we saw.
    gateway = await verify_gateway_attestation(
        fetched_gateway.attestation,
        fetched_gateway.client_binding,
        collateral=gateway_collateral,
    )

    if gateway.signer.signing_algo != signing_algo:
        raise RuntimeError('Unexpected Gateway signing algorithm')
    pin = gateway.tls_binding.spki_fingerprint
    if pin is None:
        raise RuntimeError('Missing verified Gateway TLS pin')

    # Use the attested TLS key for every subsequent Gateway request.
    async with create_pinned_tls_client(pin) as pinned:
        # 1.2 Verify each model replica.
        fetched_models = await fetch_model_attestations(
            MODEL, base_url=BASE_URL, http_client=pinned, signing_algo=signing_algo
        )

        # The reports share a nonce. Fetch collateral for each replica's hardware.
        models: list[VerifiedModelAttestation] = []
        for attestation in fetched_models.attestations:
            collateral = await fetch_model_collateral(
                attestation, fetched_models.client_binding
            )

            # Supplying collateral keeps this check local, including any GPU evidence.
            model = await verify_model_attestation(
                attestation, fetched_models.client_binding, collateral=collateral
            )
            models.append(model)

        # 1.3 Check the Gateway and model reports against Golden Measurements.
        catalog = await fetch_golden_measurements_catalog(gateway, models)

        # The catalog includes the Compose files needed for this local check.
        golden_measurements = await verify_golden_measurements(gateway, models, catalog)

        print(
            f'Verified the Gateway and {len(models)} model reports '
            f'against Golden catalog {golden_measurements["digest"]}.'
        )

        # 1.4 Select a verified model key for routing and encryption.
        public_key = next(
            (
                model.signing_public_key
                for model in models
                if model.signer.signing_algo == signing_algo
                and model.signing_public_key
            ),
            None,
        )
        if not public_key:
            raise RuntimeError('No verified Ed25519 model key')

        # Pin the request to one verified replica. The SDK derives the encryption
        # key from that replica's Ed25519 signing key.
        model_key = ModelKey(
            signing_algo=signing_algo, public_key=public_key, key_mode='standard'
        )

        # 2. Send an encrypted Chat request

        # 2.1 Use the pinned connection and a fresh receipt for this request.
        receipt = create_response_receipt()
        options = ChatCompletionOptions(
            api_key=api_key,
            base_url=BASE_URL,
            http_client=pinned,
            model_key=model_key,
            e2ee=True,
            receipt=receipt,
        )

        # 2.2 Encrypt the prompt for the selected replica. The receipt records
        # the response ID and the exact encrypted request and response bytes.
        completion = await create_chat_completion(
            model=MODEL,
            messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
            max_completion_tokens=1024,
            options=options,
        )

        # 3. Verify the response signature

        # 3.1 Fetch the signature by the response ID stored in the receipt.
        signature = await fetch_completion_signature(
            receipt.id,
            api_key=api_key,
            base_url=BASE_URL,
            http_client=pinned,
            signing_algo=signing_algo,
        )

        # 3.2 Verify the recorded bytes locally with the signer's attested key.
        verified = await verify_response(
            receipt, signature=signature, gateway=gateway, models=models
        )

        print(f'Verified {verified.signature_kind} response.')
        print(
            (completion.choices[0].message.content or '') if completion.choices else ''
        )


if __name__ == '__main__':
    asyncio.run(main())
