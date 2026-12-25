"""Choose a verified route on each attempt and bind its receipt to that session."""

from functools import partial

from ..inference.options import ClientOptions
from ..inference.plan import InferencePlan
from ..inference.protocol import SelectTarget, Target
from .deployments import Sessions
from .receipts import Receipts


def client_target(
    sessions: Sessions[ClientOptions], receipts: Receipts
) -> SelectTarget:
    generation = receipts.generation

    async def select(model: str, plan: InferencePlan) -> Target:
        session = await sessions.for_request(model, pin_model_key=plan.pin_model_key)
        key = session.model_key if plan.pin_model_key else None
        record = None
        if receipts.enabled:
            record = partial(
                receipts.register,
                session=session,
                generation=generation,
                requires_gateway_signature=plan.requires_gateway_signature,
            )
        return Target(
            session.http_client,
            key,
            record,
            partial(sessions.reject_key, model, session)
            if key and session.ephemeral
            else None,
        )

    return select
