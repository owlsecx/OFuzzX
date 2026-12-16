from __future__ import annotations

from .colour_design_system import C, color
from .interactive_helpers import prompt_mutations
from .mutation_engine import _MUTATION_KEYS, apply_mutations, preview_mutations
from .save_clipboard import _safe_name, offer_save
from .ui_primitives import ask, hint, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# MODULE — MUTATION PREVIEW
# ═══════════════════════════════════════════════════════════════


def module_mutation_preview() -> None:
    print_header("Mutation Preview")
    hint("See how the mutation engine transforms a payload before a run. "
         "All transforms are detection-only — they change shape, not meaning.")
    payload = ask("Payload to mutate", "admin")
    if not payload:
        return
    muts = prompt_mutations()
    if not muts:
        muts = [k for k, _ in _MUTATION_KEYS]
        info("No selection — showing all mutators.")
    preview = preview_mutations(payload, muts)
    for key, variants in preview.items():
        section(f"{key}  ({len(variants)} variant(s))")
        if not variants:
            print(color("    (no change)", C.DIM))
        for v in variants:
            print(f"    {color('·', C.GREEN)} {color(v, C.WHITE)}")
    full = apply_mutations([payload], muts)
    print()
    ok(f"Total payloads after mutation: {len(full)}")
    offer_save("\n".join(full), f"ofuzxx-mutations-{_safe_name(payload)}.txt")
