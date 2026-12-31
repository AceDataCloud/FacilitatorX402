from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "deploy.yaml"
DEPLOYMENT = ROOT / "deploy" / "production" / "deployment.yaml"


def workflow_text() -> str:
    return WORKFLOW.read_text()


def test_runtime_configuration_does_not_own_merchant_recipients() -> None:
    for name in ("deployment.yaml", "reconciliation-cronjob.yaml", "preflight-job.yaml", "migration-job.yaml"):
        deployment = (ROOT / "deploy/production" / name).read_text()
        assert "RECIPIENTS" not in deployment
        assert "ADDITIONAL_EXACT_RECIPIENTS" not in deployment
        assert "_PAY_TO" not in deployment


def test_deploy_runs_on_main_push_and_manual_dispatch() -> None:
    text = workflow_text()

    assert "  push:\n" in text
    assert "    branches:\n      - main\n" in text
    assert "  workflow_dispatch:\n" in text
    assert "if: github.ref == 'refs/heads/main'" in text


def test_production_deploys_queue_instead_of_cancelling() -> None:
    text = workflow_text()

    assert "concurrency:\n  group: facilitator-production\n  cancel-in-progress: false\n" in text
    assert "cancel-in-progress: true" not in text


def test_publication_never_performs_payment_cutover() -> None:
    text = workflow_text()
    release = (ROOT / "deploy/release.sh").read_text()
    run = (ROOT / "deploy/run.sh").read_text()

    assert "KUBE_CONFIG" not in text and "kubectl" not in text.lower()
    assert "deploy/release.sh" not in text
    assert 'TAG="$TAG" sh deploy/run.sh' in release
    assert "facilitator-bazaar-refresh" not in release
    assert "facilitator-bazaar-refresh" not in run
    assert "kubectl wait" not in run
    assert "index:org.opencontainers.image.revision=$GITHUB_SHA" in text
    assert "--metadata-file" in text
    assert "release-facilitator-backend-${{ github.run_attempt }}" in text
    assert "docker buildx bake -f docker-compose.yaml --push" in text


def test_runtime_changes_are_not_ignored() -> None:
    text = workflow_text()
    ignored_block = text.split("paths-ignore:", 1)[1].split("workflow_dispatch:", 1)[0]

    for runtime_path in ("x402f/**", "poetry.lock", "Dockerfile", "deploy/**", ".github/workflows/**"):
        assert runtime_path not in ignored_block


def test_payment_rails_are_disabled_in_runtime_and_reconciler() -> None:
    cronjob = (ROOT / "deploy" / "production" / "reconciliation-cronjob.yaml").read_text()
    for manifest in (DEPLOYMENT.read_text(), cronjob):
        for name in (
            "X402_BASE_EXACT_ENABLED",
            "X402_BASE_UPTO_ENABLED",
            "X402_SOLANA_MAINNET_ENABLED",
            "X402_SOLANA_RECURRING_ENABLED",
            "X402_ARBITRUM_EXACT_ENABLED",
        ):
            block = manifest.split(f"- name: {name}", 1)[1].split("- name:", 1)[0]
            assert 'value: "false"' in block
            assert "valueFrom" not in block
        assert "_SIGNER_PRIVATE_KEY" not in manifest
    assert "replicas: 0" in DEPLOYMENT.read_text()
    assert "suspend: true" in cronjob


def test_publisher_has_no_payment_activation_authority() -> None:
    text = workflow_text()
    for name in ("FACILITATOR_RELEASE_MODE", "CONFIRM_FACILITATOR_PAYMENT_RESTORE", "FACILITATOR_RESTORE_RAILS"):
        assert name not in text
    assert "docker buildx bake -f docker-compose.yaml --push" in text


def test_publisher_never_contacts_the_cluster():
    text = workflow_text()
    assert "kubectl" not in text.lower()
    assert "k8s-set-context" not in text.lower()
    assert "KUBE_CONFIG" not in text
    assert "deploy/run.sh" not in text
