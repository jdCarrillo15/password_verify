from pathlib import Path

from pwd_audit.checks.dictionary import DictionaryAndContextCheck
from pwd_audit.checks.entropy import EntropyCheck
from pwd_audit.checks.hibp import HibpBreachCheck
from pwd_audit.checks.nist import NistComplianceCheck
from pwd_audit.checks.patterns import PatternCheck
from pwd_audit.core.base import PasswordCheck

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def get_default_checks() -> list[PasswordCheck]:
    wordlists = [
        DATA_DIR / "words_es.txt",
        DATA_DIR / "words_en.txt",
    ]
    return [
        NistComplianceCheck(),
        EntropyCheck(),
        PatternCheck(),
        DictionaryAndContextCheck(wordlist_paths=wordlists),
        HibpBreachCheck(),
    ]
