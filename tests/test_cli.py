import json

from typer.testing import CliRunner

from pwd_audit.cli.app import app

runner = CliRunner()


def test_cli_json_output_offline_with_context() -> None:
    result = runner.invoke(
        app,
        ["--offline", "--json", "-c", "juan"],
        input="Juan2026!\n",
    )

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["length"] == 9
    assert "hibp_pwned_passwords" in payload["skipped_checks"]
    finding_ids = {f["check_id"] for f in payload["findings"]}
    assert "CONTEXT_USER_DATA" in finding_ids


def test_cli_rejects_empty_password() -> None:
    result = runner.invoke(app, ["--offline"], input="\n")
    assert result.exit_code == 1
