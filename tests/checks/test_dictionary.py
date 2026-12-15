from pathlib import Path

from pwd_audit.checks.dictionary import DictionaryAndContextCheck
from pwd_audit.models import AnalysisContext, Severity


def test_detects_spanish_and_english_words_with_deleet_and_accents() -> None:
    check = DictionaryAndContextCheck()

    es_result = check.evaluate("C0ntr4s3ñ4!", AnalysisContext())
    en_result = check.evaluate("P@ssw0rd99", AnalysisContext())

    assert "DICT_COMMON_WORD" in {f.check_id for f in es_result.findings}
    assert "DICT_COMMON_WORD" in {f.check_id for f in en_result.findings}


def test_detects_reversed_dictionary_word() -> None:
    result = DictionaryAndContextCheck().evaluate("nogard_99!", AnalysisContext())

    assert "DICT_COMMON_WORD" in {f.check_id for f in result.findings}


def test_detects_user_context_and_ignores_generic_email_domains() -> None:
    check = DictionaryAndContextCheck()
    ctx = AnalysisContext(user_inputs=("juan.perez@gmail.com", "AcmeCorp"))

    hit = check.evaluate("Ju4n_2026!", ctx)
    assert any(f.check_id == "CONTEXT_USER_DATA" for f in hit.findings)

    reversed_hit = check.evaluate("zerep_99!", ctx)
    assert any(f.check_id == "CONTEXT_USER_DATA" for f in reversed_hit.findings)

    generic_only = check.evaluate("gmail_kX9#mP2%zT", ctx)
    assert not any(f.check_id == "CONTEXT_USER_DATA" for f in generic_only.findings)


def test_recognizes_multi_word_passphrase_without_penalty() -> None:
    result = DictionaryAndContextCheck().evaluate(
        "verano-musica-estrella-familia",
        AnalysisContext(),
    )

    assert result.metrics["is_passphrase_candidate"] is True
    assert len(result.findings) == 1
    assert result.findings[0].check_id == "DICT_PASSPHRASE_DETECTED"
    assert result.findings[0].severity == Severity.INFO
    assert result.findings[0].penalty == 0


def test_loads_external_wordlist_file(tmp_path: Path) -> None:
    wordlist = tmp_path / "custom_es.txt"
    wordlist.write_text("orquídea\nvolcán\n", encoding="utf-8")

    check = DictionaryAndContextCheck(wordlist_paths=[wordlist])
    result = check.evaluate("0rqu1d3a!", AnalysisContext())

    assert "DICT_COMMON_WORD" in {f.check_id for f in result.findings}
