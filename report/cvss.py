"""CVSS 3.1 base score calculator."""

from math import ceil

WEIGHTS = {
    "AV":  {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC":  {"L": 0.77, "H": 0.44},
    "PR":  {
        "U_N": 0.85, "U_L": 0.62, "U_H": 0.27,
        "C_N": 0.85, "C_L": 0.68, "C_H": 0.50,
    },
    "UI":  {"N": 0.85, "R": 0.62},
    "C":   {"N": 0.00, "L": 0.22, "H": 0.56},
    "I":   {"N": 0.00, "L": 0.22, "H": 0.56},
    "A":   {"N": 0.00, "L": 0.22, "H": 0.56},
}


def _roundup(x: float) -> float:
    return ceil(x * 10) / 10


class CVSSCalculator:
    def score(
        self,
        AV: str, AC: str, PR: str, UI: str,
        S: str, C: str, I: str, A: str,
    ) -> tuple:
        scope_changed = S == "C"
        pr_key = f"{S}_{PR}"

        iss = 1 - (
            (1 - WEIGHTS["C"][C]) *
            (1 - WEIGHTS["I"][I]) *
            (1 - WEIGHTS["A"][A])
        )

        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        else:
            impact = 6.42 * iss

        exploitability = (
            8.22 *
            WEIGHTS["AV"][AV] *
            WEIGHTS["AC"][AC] *
            WEIGHTS["PR"].get(pr_key, 0.85) *
            WEIGHTS["UI"][UI]
        )

        if impact <= 0:
            base = 0.0
        elif scope_changed:
            base = _roundup(min(1.08 * (impact + exploitability), 10))
        else:
            base = _roundup(min(impact + exploitability, 10))

        return round(base, 1), self._rating(base)

    @staticmethod
    def _rating(score: float) -> str:
        if score == 0.0: return "None"
        if score < 4.0:  return "Low"
        if score < 7.0:  return "Medium"
        if score < 9.0:  return "High"
        return "Critical"
