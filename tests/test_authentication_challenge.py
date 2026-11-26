import pytest

from vaultrotate.core.authentication_challenge import (
    AuthenticationChallengeError,
    ChallengeType,
    ChallengeCategory,
    ChallengeStage,
    RotationMode,
    InterventionStatus,
    ChallengeDisposition,
    classify_challenge,
    determine_disposition,
    create_intervention,
)


TASK = "dummy-rotation-task"
ACCOUNT = "dummy-account"


@pytest.mark.parametrize(
    "challenge_type",
    [
        ChallengeType.TOTP,
        ChallengeType.SMS,
        ChallengeType.EMAIL,
        ChallengeType.PUSH,
        ChallengeType.BACKUP_CODE,
        ChallengeType.SECURITY_KEY,
    ],
)
def test_two_factor_classification(challenge_type):

    assert (
        classify_challenge(challenge_type)
        == ChallengeCategory.TWO_FACTOR
    )


@pytest.mark.parametrize(
    "challenge_type,category",
    [
        (
            ChallengeType.PASSKEY,
            ChallengeCategory.AUTHENTICATION,
        ),
        (
            ChallengeType.SECURITY_QUESTION,
            ChallengeCategory.AUTHENTICATION,
        ),
        (
            ChallengeType.CAPTCHA,
            ChallengeCategory.HUMAN_VERIFICATION,
        ),
        (
            ChallengeType.INVALID_CREDENTIALS,
            ChallengeCategory.LOGIN_FAILED,
        ),
        (
            ChallengeType.ACCOUNT_LOCKED,
            ChallengeCategory.ACCOUNT_RESTRICTED,
        ),
        (
            ChallengeType.RATE_LIMITED,
            ChallengeCategory.RETRY_LATER,
        ),
        (
            ChallengeType.UNSUPPORTED_WEBSITE,
            ChallengeCategory.MANUAL_ROTATION,
        ),
        (
            ChallengeType.UNKNOWN,
            ChallengeCategory.MANUAL_REVIEW,
        ),
    ],
)
def test_other_classifications(
    challenge_type,
    category,
):

    assert (
        classify_challenge(challenge_type)
        == category
    )


@pytest.mark.parametrize(
    "challenge_type",
    list(ChallengeType),
)
def test_unattended_login_defers(challenge_type):

    disposition = determine_disposition(
        challenge_type,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    assert disposition == ChallengeDisposition.DEFER


@pytest.mark.parametrize(
    "challenge_type",
    [
        ChallengeType.TOTP,
        ChallengeType.SMS,
        ChallengeType.EMAIL,
        ChallengeType.PUSH,
        ChallengeType.CAPTCHA,
        ChallengeType.PASSKEY,
        ChallengeType.SECURITY_KEY,
    ],
)
def test_attended_authentication_pauses(
    challenge_type,
):

    disposition = determine_disposition(
        challenge_type,
        ChallengeStage.LOGIN,
        RotationMode.ATTENDED,
    )

    assert disposition == ChallengeDisposition.PAUSE


@pytest.mark.parametrize(
    "challenge_type",
    [
        ChallengeType.INVALID_CREDENTIALS,
        ChallengeType.ACCOUNT_LOCKED,
        ChallengeType.RATE_LIMITED,
        ChallengeType.UNSUPPORTED_WEBSITE,
        ChallengeType.UNKNOWN,
    ],
)
def test_attended_failure_defers(challenge_type):

    disposition = determine_disposition(
        challenge_type,
        ChallengeStage.LOGIN,
        RotationMode.ATTENDED,
    )

    assert disposition == ChallengeDisposition.DEFER


@pytest.mark.parametrize(
    "stage",
    [
        ChallengeStage.CHANGE_SUBMISSION,
        ChallengeStage.POST_CHANGE,
        ChallengeStage.VERIFICATION,
        ChallengeStage.UNKNOWN,
    ],
)
@pytest.mark.parametrize(
    "mode",
    list(RotationMode),
)
def test_uncertain_stages_require_recovery(
    stage,
    mode,
):

    disposition = determine_disposition(
        ChallengeType.TOTP,
        stage,
        mode,
    )

    assert (
        disposition
        == ChallengeDisposition.RECOVERY
    )


def test_uncertain_change_overrides_login_stage():

    disposition = determine_disposition(
        ChallengeType.SMS,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
        website_change_uncertain=True,
    )

    assert (
        disposition
        == ChallengeDisposition.RECOVERY
    )


def test_create_two_factor_intervention():

    intervention = create_intervention(
        TASK,
        ACCOUNT,
        ChallengeType.TOTP,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    assert intervention.task_id == TASK
    assert intervention.account_id == ACCOUNT
    assert intervention.is_two_factor
    assert intervention.is_pending
    assert intervention.is_deferred
    assert intervention.can_continue_batch
    assert not intervention.requires_recovery


def test_attended_intervention():

    intervention = create_intervention(
        TASK,
        ACCOUNT,
        ChallengeType.EMAIL,
        ChallengeStage.LOGIN,
        RotationMode.ATTENDED,
    )

    assert intervention.is_two_factor

    assert (
        intervention.disposition
        == ChallengeDisposition.PAUSE
    )

    assert not intervention.can_continue_batch


def test_recovery_intervention():

    intervention = create_intervention(
        TASK,
        ACCOUNT,
        ChallengeType.SMS,
        ChallengeStage.POST_CHANGE,
        RotationMode.UNATTENDED,
    )

    assert intervention.requires_recovery
    assert not intervention.is_deferred
    assert not intervention.can_continue_batch


def test_captcha_is_not_two_factor():

    intervention = create_intervention(
        TASK,
        ACCOUNT,
        ChallengeType.CAPTCHA,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    assert not intervention.is_two_factor

    assert (
        intervention.category
        == ChallengeCategory.HUMAN_VERIFICATION
    )


def test_unique_intervention_ids():

    arguments = (
        TASK,
        ACCOUNT,
        ChallengeType.TOTP,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    first = create_intervention(*arguments)
    second = create_intervention(*arguments)

    assert first.id != second.id


def test_intervention_timestamps():

    intervention = create_intervention(
        TASK,
        ACCOUNT,
        ChallengeType.TOTP,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    assert (
        intervention.created_at
        == intervention.updated_at
    )

    assert (
        intervention.created_at.utcoffset()
        is not None
    )

    assert (
        intervention.status
        == InterventionStatus.PENDING
    )


@pytest.mark.parametrize(
    "invalid",
    [None, "", " ", 123, "x" * 257],
)
def test_invalid_task_identifier(invalid):

    with pytest.raises(
        AuthenticationChallengeError
    ):

        create_intervention(
            invalid,
            ACCOUNT,
            ChallengeType.TOTP,
            ChallengeStage.LOGIN,
            RotationMode.UNATTENDED,
        )


@pytest.mark.parametrize(
    "invalid",
    [None, "", " ", 123, "x" * 257],
)
def test_invalid_account_identifier(invalid):

    with pytest.raises(
        AuthenticationChallengeError
    ):

        create_intervention(
            TASK,
            invalid,
            ChallengeType.TOTP,
            ChallengeStage.LOGIN,
            RotationMode.UNATTENDED,
        )


def test_invalid_challenge_type():

    with pytest.raises(
        AuthenticationChallengeError
    ):

        classify_challenge("TOTP")


def test_invalid_stage():

    with pytest.raises(
        AuthenticationChallengeError
    ):

        determine_disposition(
            ChallengeType.TOTP,
            "login",
            RotationMode.UNATTENDED,
        )


def test_invalid_mode():

    with pytest.raises(
        AuthenticationChallengeError
    ):

        determine_disposition(
            ChallengeType.TOTP,
            ChallengeStage.LOGIN,
            "unattended",
        )


def test_invalid_uncertainty_flag():

    with pytest.raises(
        AuthenticationChallengeError
    ):

        determine_disposition(
            ChallengeType.TOTP,
            ChallengeStage.LOGIN,
            RotationMode.UNATTENDED,
            website_change_uncertain="false",
        )


def test_pre_change_challenge_can_defer():

    disposition = determine_disposition(
        ChallengeType.TOTP,
        ChallengeStage.PRE_CHANGE,
        RotationMode.UNATTENDED,
    )

    assert disposition == ChallengeDisposition.DEFER
