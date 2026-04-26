from abac import AccessDenied, PolicyAdministrationPoint, PolicyGroup, Rule


def build_example_policy_engine() -> PolicyAdministrationPoint:
    pap = PolicyAdministrationPoint()

    pap.create_policy_group(PolicyGroup(id="documents-policy", name="Documents Access Policy"))

    read_rule = pap.create_rule(
        Rule(
            id="read_docs_internal",
            name="Permit internal users to read documents",
            effect="permit",
            subject={"tags": {"contains": "internal"}},
            resource={"collection": "documents"},
            actions=["read"],
            description="Allow internal users to read document collection content.",
        )
        , group_id="documents-policy"
    )

    delete_rule = pap.create_rule(
        Rule(
            id="deny_low_clearance_delete_documents",
            name="Deny delete when clearance too low",
            effect="deny",
            subject={"clearance": {"lte": "confidential"}},
            resource={"collection": "documents"},
            actions=["delete"],
            description="Deny document delete for users with low clearance.",
        )
        , group_id="documents-policy"
    )

    update_rule = pap.create_rule(
        Rule(
            id="permit_owner_update_own_documents",
            name="Permit owner update on own documents",
            effect="permit",
            subject={"id": {"eq_attribute": "resource.owner_id"}},
            resource={"collection": "documents"},
            actions=["update"],
            description="Allow owners to update their own document resources.",
        )
        , group_id="documents-policy"
    )

    # rules are created directly inside the policy group above

    pap.create_collection_policy("documents", ["documents-policy"])

    return pap


def resolve_attribute_value(attributes: dict, key: str):
    if key in attributes:
        return attributes[key]
    return None


def main() -> None:
    pap = build_example_policy_engine()

    user = {
        "id": "user-100",
        "email": "alice@example.com",
        "name": "Alice",
        "tags": ["internal", "engineering"],
        "clearance": "secret",
    }

    document = {
        "id": "doc-200",
        "collection": "documents",
        "owner_id": "user-100",
        "classification": "confidential",
        "tags": ["internal"],
    }

    examples = [
        ("read", user, document),
        ("delete", user, document),
        ("update", user, document),
    ]

    for action, subject, resource in examples:
        try:
            allowed = pap.enforce_over_resources(subject, resource, action, collection=resource["collection"])
            print(f"{action.upper()} allowed: {allowed}")
        except AccessDenied as exc:
            print(f"{action.upper()} denied: {exc}")


if __name__ == "__main__":
    main()
