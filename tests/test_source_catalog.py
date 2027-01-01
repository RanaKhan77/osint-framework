"""Catalogue metadata contract for registered source modules.

``ModuleSpec`` validates individual fields with pydantic, but the
catalogue-level expectations contributors rely on have no guard: the dict key
matching ``spec.name``, non-empty descriptions, unique input types, https
terms URLs, and well-formed uppercase ``key_env`` names. A malformed spec
should fail the suite, not a release. Offline by construction: importing the
catalogue performs no provider query and the test never runs a module.
"""

from osint_framework.catalog import modules


def test_registered_modules_satisfy_metadata_contract():
    catalogue = modules()
    assert catalogue, "catalogue must register at least one source module"

    for name, module in sorted(catalogue.items()):
        spec = module.spec
        where = f"module {name!r}: "

        assert name == spec.name, where + f"catalogue key {name!r} != spec.name {spec.name!r}"

        assert spec.description.strip(), where + "description must not be empty or blank"

        input_types = list(spec.input_types)
        assert input_types, where + "input_types must not be empty"
        assert len(set(input_types)) == len(input_types), (
            where + f"duplicate input_types {input_types}"
        )

        assert spec.terms_url.startswith("https://"), (
            where + f"terms_url must start with https://: {spec.terms_url!r}"
        )

        key_env = list(spec.key_env)
        for entry in key_env:
            assert entry and entry == entry.upper(), (
                where + f"key_env entries must be non-empty uppercase names: {entry!r}"
            )
            assert entry.isidentifier(), (
                where + f"key_env entry is not a valid environment-variable name: {entry!r}"
            )
        assert len(set(key_env)) == len(key_env), where + f"duplicate key_env entries {key_env}"
