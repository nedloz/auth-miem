import logging
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app import security
from app.database import get_db
from app.mail import (
    EmailDeliveryError,
    EmailTemplateNotFound,
    EmailTemplateVariablesError,
    send_templated_email,
)
from app.models import User
from app.redis import (
    get_profile_cache,
    set_profile_cache,
)
from app.schemas import (
    InternalEmailNotificationRequest,
    InternalEmailVerificationRequest,
    InternalUserProfilePayload,
    InternalUserProfileResponse,
)
from app.security import (
    verify_internal_service_request,
)
from app.verification import request_email_verification


logger = logging.getLogger(__name__)

router = APIRouter()


async def require_notification_service(caller: str = Depends(verify_internal_service_request)) -> None:
    if security.INTERNAL_AUTH_MODE != "mtls" or caller != "db-svc":
        raise HTTPException(status_code=403, detail="Forbidden internal service")


@router.post("/notifications/email", dependencies=[Depends(require_notification_service)])
async def send_internal_email_notification(
    data: InternalEmailNotificationRequest,
    db: AsyncSession = Depends(get_db),
):
    async with db.begin():
        recipient = await db.scalar(select(User.email).where(
            User.id == data.user_id,
            User.is_active.is_(True),
            User.is_email_verified.is_(True),
        ))
    if recipient is None:
        return {"status": "skipped"}

    try:
        await send_templated_email(recipient, data.event_type, None, data.variables, kind="notification")
    except EmailTemplateNotFound as exc:
        raise HTTPException(status_code=404, detail="Email notification template not found") from exc
    except EmailTemplateVariablesError as exc:
        raise HTTPException(status_code=422, detail="Email template variables do not match") from exc
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=503, detail="Notification email could not be sent") from exc
    return {"status": "sent"}


@router.post("/notifications/email-verification", dependencies=[Depends(require_notification_service)])
async def send_internal_email_verification(
    data: InternalEmailVerificationRequest,
    db: AsyncSession = Depends(get_db),
):
    # Только административный сервис может запрашивать повторное письмо.
    # Получатель и ссылка берутся из auth, а не из произвольных полей запроса.
    result = await request_email_verification(db, data.user_id)
    return {"status": result}


@router.get(
    "/users/{user_id}/profile",
    response_model=InternalUserProfileResponse,
)
async def get_internal_user_profile(
    user_id: UUID,
    _: str = Depends(
        verify_internal_service_request
    ),
    db: AsyncSession = Depends(get_db),
):
    logger.info(
        "Internal API: profile requested "
        "for user_id=%s",
        user_id,
    )

    # =========================================================
    # REDIS CACHE
    # =========================================================

    cached = await get_profile_cache(
        user_id,
        "internal",
    )

    if cached is not None:
        return InternalUserProfileResponse.model_validate(
            cached
        )

    # =========================================================
    # POSTGRESQL
    # =========================================================

    stmt = (
        select(User)
        .options(
            selectinload(
                User.profile
            )
        )
        .where(
            User.id == user_id,
            User.is_active.is_(True),
        )
    )

    result = await db.execute(stmt)

    user = result.scalars().first()

    if user is None:
        raise HTTPException(
            status_code=404,
            detail="User not found",
        )

    profile = user.profile

    response = InternalUserProfileResponse(
        id=user.id,
        email=user.email,
        role=user.role,
        profile=InternalUserProfilePayload(
            first_name=(
                profile.first_name
                if profile
                else None
            ),
            last_name=(
                profile.last_name
                if profile
                else None
            ),
            telegram_username=(
                profile.telegram_username
                if profile
                else None
            ),
            university_id=(
                profile.university_id
                if profile
                else None
            ),
            campus_id=(
                profile.campus_id
                if profile
                else None
            ),
            faculty_id=(
                profile.faculty_id
                if profile
                else None
            ),
            program_id=(
                profile.program_id
                if profile
                else None
            ),
            year=(
                profile.year
                if profile
                else None
            ),
            group_name=(
                profile.group_name
                if profile
                else None
            ),
            preferences=(
                profile.preferences_json
                if profile
                else {}
            ),
        ),
    )

    # =========================================================
    # SAVE TO REDIS
    # =========================================================

    await set_profile_cache(
        user_id,
        "internal",
        response.model_dump(
            mode="json"
        ),
    )

    return response
