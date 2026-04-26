import enum

class ACTIONS(enum.Enum):
    # all actions
    VIEW_COLLECTION = "view_collection"
    CREATE_DOCUMENT = "create_collection"

class OPERATIONS(enum.Enum):
    EQ = "eq"
    NEQ = "neq"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    CONTAINS = "contains"
    STARTS_WITH = "starts_with"
    ENDS_WITH = "ends_with"


SEED_POLICY_GROUPS = [
    {
    }
]