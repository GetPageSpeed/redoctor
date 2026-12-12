"""A polynomial finding needs an input whose cost was measured.

The product automaton finds ambiguity. Ambiguity makes a backtracking engine
slow only when the match can fail after it, so every polynomial result is
confirmed in the VM and carries the measured degree.
"""

import pytest

from redoctor import Config, check
from redoctor.automaton.checker import AutomatonChecker
from redoctor.automaton.validation import (
    MIN_EXPONENT,
    UNCONFIRMED_MESSAGE,
    confirm_polynomial,
    measure_exponent,
)
from redoctor.diagnostics.attack_pattern import AttackPattern
from redoctor.diagnostics.diagnostics import Status
from redoctor.parser.flags import Flags
from redoctor.parser.parser import parse
from redoctor.vm.builder import build_program


def program_for(pattern):
    return build_program(parse(pattern, Flags()))


# Ambiguous, and linear: nothing after the ambiguous part can fail, or the
# ambiguous part is entered at most once per input.
AMBIGUOUS_BUT_LINEAR = [
    r"(?=a)[^&]*(.*)",
    # Query-parameter stripping as generated for nginx page caches.
    r"(.*)(?:&|^)utm_source=[^&]*(.*)",
    r"^(.*)(?:&|^)utm_source=[^&]*(.*)",
    r"(.*)&&+(.*)",
    r"[^&]*(.*)",
    r".*.*",
    r".*a.*a",
    # The widely used email and URL shapes.
    r"^[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}$",
    r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
    r"^(https?://)?([a-zA-Z0-9_\-]+\.)+[a-zA-Z]{2,}(/.*)?$",
    # A common rewrite shape.
    r"^(.*)/(\d{1,4})/(.*)$",
]

# (pattern, measured degree)
POLYNOMIAL = [
    (r"a*a*b", 2),
    (r".*.*x", 2),
    (r"\w+\w+;", 2),
    (r"x.*y.*z", 2),
    (r"^a*aa*$", 2),
    (r"^.*a.*a$", 2),
    (r"^.*a.*a.*a$", 3),
    (r"a*a*a*b", 3),
    (r"a*a*a*a*b", 4),
    (r"^(.*)(.*)(.*)(.*)x$", 4),
    # Lookaround is measured the way the automaton analyses it: as empty.
    (r"^(?=a).*.*y$", 2),
    (r"(?=a).*.*y", 2),
    (r"^(?!x).*.*y$", 2),
    (r"(?<=b).*.*y", 2),
]


class TestAmbiguousButLinear:
    @pytest.mark.parametrize("pattern", AMBIGUOUS_BUT_LINEAR)
    def test_not_reported_as_vulnerable(self, pattern):
        result = check(pattern, config=Config.quick())
        assert not result.is_vulnerable

    @pytest.mark.parametrize("pattern", AMBIGUOUS_BUT_LINEAR)
    def test_automaton_reports_unconfirmed_ambiguity(self, pattern):
        result = AutomatonChecker(Config.quick()).check(pattern)
        assert result.status == Status.UNKNOWN
        assert result.message == UNCONFIRMED_MESSAGE

    def test_fuzzer_cannot_turn_unconfirmed_ambiguity_into_safe(self):
        """The fuzzer finding nothing is not a proof of safety."""
        result = check(r"[^&]*(.*)", config=Config.quick())
        assert result.status == Status.UNKNOWN


class TestConfirmedPolynomial:
    @pytest.mark.parametrize("pattern,degree", POLYNOMIAL)
    def test_reports_measured_degree(self, pattern, degree):
        result = AutomatonChecker(Config.quick()).check(pattern)
        assert result.is_vulnerable
        assert result.complexity.is_polynomial
        assert result.complexity.degree == degree

    @pytest.mark.parametrize("pattern,degree", POLYNOMIAL)
    def test_reported_attack_is_super_linear(self, pattern, degree):
        """The attack string in the report is the one that was measured."""
        result = AutomatonChecker(Config.quick()).check(pattern)
        attack = result.attack_pattern
        program = build_program(parse(pattern, Flags()), lookaround_as_empty=True)
        exponent = measure_exponent(
            program, attack.prefix, attack.pump, attack.suffix, 256
        )
        assert exponent >= MIN_EXPONENT

    def test_exponential_finding_is_unchanged(self):
        result = check(r"^(a+)+$", config=Config.quick())
        assert result.is_vulnerable
        assert result.complexity.is_exponential


class TestMeasureExponent:
    def test_linear_input(self):
        exponent = measure_exponent(program_for(r"^a*b"), "", "a", "!", 256)
        assert exponent < MIN_EXPONENT

    def test_quadratic_input(self):
        exponent = measure_exponent(program_for(r"a*a*b"), "", "a", "!", 256)
        assert 1.5 <= exponent < 2.5

    def test_step_budget_gives_a_lower_bound(self):
        """A run cut short by the step budget still counts as growth."""
        exponent = measure_exponent(program_for(r"^(.*a){10}$"), "", "a", "!", 256)
        assert exponent >= MIN_EXPONENT

    def test_shortest_input_over_budget_counts_as_growth(self):
        """No size completes, so the exponent is bounded by steps >= length^k."""
        program = program_for(r"^(.*a){10}$")
        exponent = measure_exponent(program, "a" * 30, "a", "!", 256)
        assert exponent >= MIN_EXPONENT

    def test_too_short_to_measure(self):
        assert measure_exponent(program_for(r"a*a*b"), "", "a", "!", 3) is None


class TestConfirmPolynomial:
    def test_replaces_a_matching_suffix_with_a_failing_one(self):
        """The witness suffix "b" completes the match, so "!" is used."""
        attack = AttackPattern(prefix="a", pump="a", suffix="b")
        degree, confirmed = confirm_polynomial(program_for(r"a*a*b"), attack, 256)
        assert degree == 2
        assert confirmed.suffix == "!"

    def test_takes_the_pump_from_the_prefix(self):
        attack = AttackPattern(prefix="xy", pump="\x00", suffix="z")
        degree, confirmed = confirm_polynomial(program_for(r"x.*y.*z"), attack, 256)
        assert degree == 2
        assert confirmed.pump == "y"

    def test_returns_none_when_every_candidate_is_linear(self):
        attack = AttackPattern(prefix="\x00", pump="\x00", suffix="!")
        assert confirm_polynomial(program_for(r"[^&]*(.*)"), attack, 256) is None
