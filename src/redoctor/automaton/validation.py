"""Confirm a polynomial witness by measuring step growth in the VM.

The product automaton finds ambiguity: two ways to read the same input.
Ambiguity costs a backtracking engine only when the match fails after it and
the engine has to try the other readings. A pattern such as ``[^&]*(.*)`` is
ambiguous and still linear, because nothing after the pair can fail.

So a polynomial finding is reported only when some input built from the
witness makes the VM's step count grow faster than linearly, and the degree
reported is the one measured.
"""

import math
from typing import List, Optional, Tuple

from redoctor.diagnostics.attack_pattern import AttackPattern
from redoctor.vm.interpreter import Interpreter, MatchResult
from redoctor.vm.program import Program

# Pump counts grow by about half each time. Steps close together keep the last
# two measurements near the step budget, where the leading term dominates.
PUMP_COUNTS = (2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256)

# Step budget for one VM run.
MAX_STEPS = 100000

# Growth exponent from which an input counts as super-linear. A linear input
# measures just under 1; a quadratic one measures 1.6 or more at these sizes.
MIN_EXPONENT = 1.5

# The witness suffix is a path to an accepting state, so on an unanchored
# pattern it often completes the match. These are tried as well.
FAILING_SUFFIXES = ("!", "\n")

# How many distinct prefix characters are tried as a pump.
MAX_PREFIX_PUMPS = 4

UNCONFIRMED_MESSAGE = (
    "Polynomial ambiguity found, but no generated input grew faster than linearly."
)


def measure_exponent(
    program: Program, prefix: str, pump: str, suffix: str, max_length: int
) -> Optional[float]:
    """Estimate the growth exponent of VM steps for ``prefix + pump*n + suffix``.

    Returns:
        The exponent k of steps ~ n^k, or None when fewer than two sizes fit
        in ``max_length``. When the step budget cuts the series short the
        value is a lower bound.
    """
    completed: List[Tuple[int, int]] = []
    timed_out: Optional[Tuple[int, int]] = None
    for count in PUMP_COUNTS:
        text = prefix + pump * count + suffix
        if len(text) > max_length:
            break
        result, steps = Interpreter(program, MAX_STEPS).match(text)
        if result == MatchResult.TIMEOUT:
            if not completed:
                # Even the shortest input exhausts the budget, so there is no
                # growth to measure: bound the exponent by steps >= length^k.
                return math.log(steps) / math.log(max(len(text), 2))
            timed_out = (count, steps)
            break
        completed.append((count, steps))

    exponents = []
    if len(completed) >= 3:
        exponents.append(_extrapolated_exponent(*completed[-3:]))
    elif len(completed) == 2:
        exponents.append(_exponent(completed[-2], completed[-1]))
    if completed and timed_out:
        # The run was cut short, so this is a lower bound.
        exponents.append(_exponent(completed[-1], timed_out))
    if not exponents:
        return None
    return max(exponents)


def _exponent(first: Tuple[int, int], second: Tuple[int, int]) -> float:
    return math.log(second[1] / first[1]) / math.log(second[0] / first[0])


def _extrapolated_exponent(
    first: Tuple[int, int], second: Tuple[int, int], third: Tuple[int, int]
) -> float:
    """Exponent the local slope is heading for.

    Steps are a polynomial in n, so at the sizes the step budget allows the
    lower-order terms still pull the local slope below the degree: a quartic
    measures about 3.1. The slope approaches the degree as k - c/n, and two
    slopes are enough to solve for k. The result is kept within one of the
    last slope, so a noisy pair cannot invent a degree.
    """
    slope_1 = _exponent(first, second)
    slope_2 = _exponent(second, third)
    size_1 = math.sqrt(first[0] * second[0])
    size_2 = math.sqrt(second[0] * third[0])
    limit = slope_2 + (slope_2 - slope_1) * size_1 / (size_2 - size_1)
    return min(limit, slope_2 + 1)


def confirm_polynomial(
    program: Program, attack: AttackPattern, max_length: int
) -> Optional[Tuple[int, AttackPattern]]:
    """Find an input derived from ``attack`` that grows super-linearly.

    The witness names where the ambiguity sits; its pump and suffix are
    approximate. The characters of the prefix are tried as pumps too (they
    are what led into the ambiguous states), and each pump is tried with the
    witness suffix and with suffixes meant to fail the match.

    Returns:
        (measured degree, confirmed attack pattern), or None when every
        candidate grows linearly.
    """
    pumps = [attack.pump]
    for char in reversed(attack.prefix):
        if char not in pumps and len(pumps) <= MAX_PREFIX_PUMPS:
            pumps.append(char)
    suffixes = [attack.suffix]
    suffixes.extend(s for s in FAILING_SUFFIXES if s != attack.suffix)

    for pump in pumps:
        best_exponent = None
        best_suffix = None
        for suffix in suffixes:
            exponent = measure_exponent(
                program, attack.prefix, pump, suffix, max_length
            )
            if exponent is not None and (
                best_exponent is None or exponent > best_exponent
            ):
                best_exponent = exponent
                best_suffix = suffix
        if best_exponent is not None and best_exponent >= MIN_EXPONENT:
            confirmed = AttackPattern(
                prefix=attack.prefix,
                pump=pump,
                suffix=best_suffix,
                base=attack.base,
                repeat=attack.repeat,
            )
            return max(2, int(round(best_exponent))), confirmed
    return None
