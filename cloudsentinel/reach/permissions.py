"""What one identity can do: is it an administrator, which data it can read or destroy, and how it could gain more.

Three answers, never two. "yes" needs AWS's simulator to allow it with nothing left unanswered. "no" needs the simulator
to deny it, and nothing else to let the identity in. Anything else is "cannot_tell", with the reason.

Policy documents are read for two things only: which names to ask the simulator about, and whether a "no" from it is
certain. They never turn a "no" into a "yes".
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from cloudsentinel.reach.account import Account, Principal, is_sensitive
from cloudsentinel.reach.simulator import ALLOWED, EXPLICIT_DENY, Evaluation, Simulator

YES, NO, CANNOT_TELL = "yes", "no", "cannot_tell"
ANSWER_ORDER = {YES: 0, CANNOT_TELL: 1, NO: 2}  # the most exposed first

# An administrator can do all of these anywhere. Missing any one means it isn't one.
ADMIN_PROBE = [
    "iam:CreateUser", "iam:AttachUserPolicy", "iam:PutRolePolicy", "iam:CreateAccessKey", "iam:PassRole", "sts:AssumeRole",
    "ec2:RunInstances", "lambda:CreateFunction", "s3:GetObject", "s3:DeleteBucket", "secretsmanager:GetSecretValue",
    "kms:Decrypt", "rds:DeleteDBInstance",
]
# A role trusted by one of these services can be handed to new compute it starts.
COMPUTE_STARTERS = {
    "lambda.amazonaws.com": "lambda:CreateFunction",
    "ec2.amazonaws.com": "ec2:RunInstances",
    "ecs-tasks.amazonaws.com": "ecs:RunTask",
    "cloudformation.amazonaws.com": "cloudformation:CreateStack",
    "glue.amazonaws.com": "glue:CreateJob",
    "sagemaker.amazonaws.com": "sagemaker:CreateNotebookInstance",
}
PROBE_NAME = "cloudsentinel-probe"  # an object or database user name that nothing is called
MAXIMUM_PROBES_PER_BUCKET = 5
MAXIMUM_NAMES = 50
MAXIMUM_UNKNOWNS = 20
SSO_ROLE_PATTERN = "AWSReservedSSO_{name}_[0-9a-f]{{8,32}}"


def as_list(value) -> list:
    if value is None:
        return []
    return [value] if isinstance(value, (str, dict)) else list(value)


def statements(document: dict | None) -> list[dict]:
    return [statement for statement in as_list((document or {}).get("Statement")) if isinstance(statement, dict)]


def action_matches(pattern, action: str) -> bool:
    return isinstance(pattern, str) and fnmatch.fnmatchcase(action.lower(), pattern.lower())


def grants_everything(document: dict | None) -> bool:
    return any(statement.get("Effect") == "Allow" and "Condition" not in statement
               and any(action in ("*", "*:*") for action in as_list(statement.get("Action")))
               and "*" in as_list(statement.get("Resource")) for statement in statements(document))


def is_static_admin(principal: Principal) -> bool:
    """Whether its policies grant everything. Used to pick which users and roles count as stronger targets. One with a
    permission boundary is included, but finding a way to it is never a certain yes, see capped(). What the identity
    being checked can do to them is the simulator's answer, not this."""
    return any(grants_everything(policy.document) for policy in principal.policies)


def capped(answer: Answer, target: Principal) -> Answer:
    if answer.value == YES and target.has_boundary:
        return Answer(CANNOT_TELL, {"code": "not_supported", "detail": "the target has a permission boundary, which isn't read"})
    return answer


def resource_may_match(pattern, resource: str) -> bool:
    """Whether a policy's resource could cover something next to the made-up name we asked about: the same bucket, the
    same database. A pattern with a variable such as ${aws:username} could match anything."""
    if not isinstance(pattern, str):
        return False
    if resource == "*" or "${" in pattern or fnmatch.fnmatchcase(resource, pattern):
        return True
    return "/" in resource and "/" in pattern and fnmatch.fnmatchcase(resource.split("/", 1)[0], pattern.split("/", 1)[0])


def may_allow(principal: Principal, action: str, resource: str) -> bool:
    """Whether any of its policies could allow this action on something like this resource. One that couldn't be read
    might."""
    for policy in principal.policies:
        if policy.document is None:
            return True
        for statement in statements(policy.document):
            if statement.get("Effect") != "Allow":
                continue
            if "NotAction" not in statement and not any(action_matches(pattern, action) for pattern in as_list(statement.get("Action"))):
                continue
            if "NotResource" in statement or any(resource_may_match(pattern, resource) for pattern in as_list(statement.get("Resource"))):
                return True
    return False


def principals_named(statement: dict) -> list[str]:
    named = statement.get("Principal")
    if named == "*":
        return ["*"]
    if not isinstance(named, dict):
        return []
    return [str(value) for key in ("AWS", "Service", "Federated") for value in as_list(named.get(key))]


def names_principal(named: str, principal: Principal) -> bool:
    """Whether a policy's principal is this identity, or a session of this role. Naming the account isn't: in the same
    account, that leaves the decision to the identity's own policies, which the simulator has answered."""
    if named in ("*", principal.arn):
        return True
    if principal.kind == "role":
        account_id = principal.arn.split(":")[4]
        return named.startswith(f"arn:aws:sts::{account_id}:assumed-role/{principal.name}/")
    return False


def may_let_in(document: dict | None, principal: Principal, action: str) -> bool:
    """Whether a resource's own policy could let this identity do this. Anything unclear counts as yes."""
    for statement in statements(document):
        if statement.get("Effect") != "Allow" or not statement_covers(statement, action):
            continue
        if "NotPrincipal" in statement or any(names_principal(named, principal) for named in principals_named(statement)):
            return True
    return False


ONLY_TLS = {"aws:securetransport"}  # "deny without TLS" doesn't stop anyone who uses HTTPS, as the AWS tools do


def may_block(document: dict | None, principal: Principal, action: str) -> bool:
    """Whether a resource's own policy could deny this identity this action."""
    for statement in statements(document):
        if statement.get("Effect") != "Deny" or not statement_covers(statement, action):
            continue
        condition_keys = {key.lower() for test in (statement.get("Condition") or {}).values() if isinstance(test, dict) for key in test}
        if condition_keys and condition_keys <= ONLY_TLS:
            continue
        if "NotPrincipal" in statement or any(names_principal(named, principal) for named in principals_named(statement)):
            return True
    return False


def statement_covers(statement: dict, action: str) -> bool:
    if "NotAction" in statement:
        return not any(action_matches(pattern, action) for pattern in as_list(statement.get("NotAction")))
    return any(action_matches(pattern, action) for pattern in as_list(statement.get("Action")))


@dataclass
class Answer:
    value: str
    unknown: dict | None = None
    because: tuple[str, ...] = ()


def better(first: Answer, second: Answer) -> Answer:
    """The more exposed of two ways to do the same thing."""
    return first if ANSWER_ORDER[first.value] <= ANSWER_ORDER[second.value] else second


def both(first: Answer, second: Answer) -> Answer:
    """Two things that are both needed."""
    if first.value == NO or second.value == NO:
        return Answer(NO)
    if first.value == YES and second.value == YES:
        return Answer(YES, because=first.because + second.because)
    return first if first.value == CANNOT_TELL else second


@dataclass
class Check:
    principal: Principal
    account: Account
    simulator: Simulator
    unknown: list[dict] = field(default_factory=list)

    @property
    def resource_policy_code(self) -> str:
        return "resource_policy_for_role" if self.principal.kind == "role" else "resource_policy"

    @staticmethod
    def policy_detail(resource_policy: dict, verb: str, action: str) -> str:
        if resource_policy.get("Unread"):
            return f"the resource's own policy couldn't be read, and may {verb} {action}"
        return f"the resource's own policy may {verb} {action}"

    # ---------- asking ----------

    def ask(self, actions: list[str], resources: list[str]) -> dict[tuple[str, str], Evaluation]:
        if not actions or not resources:
            return {}
        return {(evaluation.action, evaluation.resource): evaluation
                for evaluation in self.simulator.ask(self.principal.arn, actions, resources)}

    def settle(self, evaluation: Evaluation | None, action: str, resource_policy: dict | None = None,
               made_up_name: bool = False) -> Answer:
        """One simulator answer, made safe. made_up_name: the resource was named by us, so a narrower Allow may miss it."""
        if evaluation is None:
            return Answer(CANNOT_TELL, {"code": "call_failed", "detail": f"no answer for {action}"})
        if evaluation.decision == EXPLICIT_DENY:
            return Answer(NO)
        if evaluation.decision == ALLOWED:
            if evaluation.missing_context:
                return Answer(CANNOT_TELL, {"code": "missing_condition_value", "detail": ", ".join(evaluation.missing_context)[:500]})
            if resource_policy is not None and may_block(resource_policy, self.principal, action):
                return Answer(CANNOT_TELL, {"code": self.resource_policy_code, "detail": self.policy_detail(resource_policy, "block", action)})
            return Answer(YES, because=evaluation.matched)
        if resource_policy is not None and may_let_in(resource_policy, self.principal, action):
            return Answer(CANNOT_TELL, {"code": self.resource_policy_code, "detail": self.policy_detail(resource_policy, "allow", action)})
        if made_up_name and may_allow(self.principal, action, evaluation.resource):
            return Answer(CANNOT_TELL, {"code": "narrower_permission", "detail": f"a narrower permission may allow {action}"})
        return Answer(NO)

    def note(self, answer: Answer) -> Answer:
        if answer.unknown and answer.unknown not in self.unknown and len(self.unknown) < MAXIMUM_UNKNOWNS:
            self.unknown.append(answer.unknown)
        return answer

    # ---------- is it an administrator ----------

    def is_admin(self) -> str:
        evaluations = self.ask(ADMIN_PROBE, ["*"])
        decisions = [evaluations.get((action, "*")) for action in ADMIN_PROBE]
        if all(evaluation and evaluation.is_clear_yes for evaluation in decisions):
            return YES
        if any(evaluation and evaluation.decision != ALLOWED for evaluation in decisions):
            return NO
        self.note(Answer(CANNOT_TELL, {"code": "missing_condition_value", "detail": "whether it's an administrator depends on a condition"}))
        return CANNOT_TELL

    # ---------- data ----------

    def bucket_probes(self, bucket_name: str) -> list[str]:
        """Object names to ask about, built from the paths in its own policies, so reports/* isn't missed."""
        probes = [f"arn:aws:s3:::{bucket_name}/{PROBE_NAME}"]
        for policy in self.principal.policies:
            for statement in statements(policy.document):
                for resource in as_list(statement.get("Resource")):
                    if not isinstance(resource, str) or not resource.startswith("arn:aws:s3:::") or "/" not in resource:
                        continue
                    bucket_pattern, path_pattern = resource[len("arn:aws:s3:::"):].split("/", 1)
                    if fnmatch.fnmatchcase(bucket_name, bucket_pattern):
                        probes.append(f"arn:aws:s3:::{bucket_name}/{re.sub(r'[*?]', PROBE_NAME, path_pattern)}")
        return list(dict.fromkeys(probes))[:MAXIMUM_PROBES_PER_BUCKET]

    def bucket_answers(self) -> list[tuple[str, bool, Answer, Answer]]:
        """(name, sensitive, read, destroy) for each bucket."""
        buckets = self.account.buckets
        probes = {bucket.name: self.bucket_probes(bucket.name) for bucket in buckets}
        objects = self.ask(["s3:GetObject", "s3:DeleteObject"], [probe for names in probes.values() for probe in names])
        whole = self.ask(["s3:DeleteBucket"], [f"arn:aws:s3:::{bucket.name}" for bucket in buckets])
        found = []
        for bucket in buckets:
            read, destroy = Answer(NO), Answer(NO)
            for probe in probes[bucket.name]:
                read = better(read, self.settle(objects.get(("s3:GetObject", probe)), "s3:GetObject", bucket.policy, True))
                destroy = better(destroy, self.settle(objects.get(("s3:DeleteObject", probe)), "s3:DeleteObject", bucket.policy, True))
            destroy = better(destroy, self.settle(whole.get(("s3:DeleteBucket", f"arn:aws:s3:::{bucket.name}")), "s3:DeleteBucket",
                                                  bucket.policy))
            found.append((bucket.name, is_sensitive(bucket.tags), self.note(read), self.note(destroy)))
        return found

    def kms_key_arn(self, key: str, region: str) -> str:
        if key.startswith("arn:"):
            return key
        if key.startswith("alias/"):
            return f"arn:aws:kms:{region}:{self.account.account_id}:{key}"
        return f"arn:aws:kms:{region}:{self.account.account_id}:key/{key}"

    def secret_answers(self) -> list[tuple[str, bool, Answer, Answer]]:
        secrets = self.account.secrets
        evaluations = self.ask(["secretsmanager:GetSecretValue", "secretsmanager:DeleteSecret"], [secret.arn for secret in secrets])
        keys = {secret.arn: self.kms_key_arn(secret.kms_key, secret.region) for secret in secrets
                if secret.kms_key and secret.kms_key.rsplit(":", 1)[-1] != "alias/aws/secretsmanager"}
        decrypt = self.ask(["kms:Decrypt"], sorted(set(keys.values())))
        found = []
        for secret in secrets:
            read = self.settle(evaluations.get(("secretsmanager:GetSecretValue", secret.arn)), "secretsmanager:GetSecretValue", secret.policy)
            if secret.arn in keys and read.value != NO:
                # Its own key may also let the identity in through the key's policy, so a "no" here isn't certain.
                key_answer = self.settle(decrypt.get(("kms:Decrypt", keys[secret.arn])), "kms:Decrypt")
                if key_answer.value == NO:
                    key_answer = Answer(CANNOT_TELL, {"code": self.resource_policy_code,
                                                      "detail": "the secret's KMS key policy may allow kms:Decrypt"})
                read = both(read, key_answer)
            destroy = self.settle(evaluations.get(("secretsmanager:DeleteSecret", secret.arn)), "secretsmanager:DeleteSecret", secret.policy)
            found.append((secret.name, True, self.note(read), self.note(destroy)))  # every secret counts as sensitive
        return found

    def database_answers(self) -> list[tuple[str, bool, Answer, Answer]]:
        databases = self.account.databases
        account_id = self.account.account_id
        connect = {database.arn: f"arn:aws:rds-db:{database.region}:{account_id}:dbuser:{database.resource_id}/{PROBE_NAME}"
                   for database in databases if database.resource_id}
        evaluations = self.ask(["rds:ModifyDBInstance", "rds:ModifyDBCluster", "rds:DeleteDBInstance", "rds:DeleteDBCluster"],
                               [database.arn for database in databases])
        statements_run = self.ask(["rds-data:ExecuteStatement"], [database.arn for database in databases if database.is_cluster])
        connections = self.ask(["rds-db:connect"], list(connect.values()))
        found = []
        for database in databases:
            modify, delete = ("rds:ModifyDBCluster", "rds:DeleteDBCluster") if database.is_cluster else ("rds:ModifyDBInstance", "rds:DeleteDBInstance")
            # Reading includes resetting the main password, which needs no other access.
            read = self.settle(evaluations.get((modify, database.arn)), modify)
            if database.is_cluster:
                read = better(read, self.settle(statements_run.get(("rds-data:ExecuteStatement", database.arn)), "rds-data:ExecuteStatement"))
            if database.arn in connect:
                read = better(read, self.settle(connections.get(("rds-db:connect", connect[database.arn])), "rds-db:connect", made_up_name=True))
            destroy = self.settle(evaluations.get((delete, database.arn)), delete)
            found.append((database.name, is_sensitive(database.tags), self.note(read), self.note(destroy)))
        return found

    # ---------- ways to gain more access ----------

    def per_target(self, path: str, actions: list[str], targets: list[Principal], evaluations: dict,
                   target_is_admin: bool = True) -> list[dict]:
        entries = []
        for target in targets:
            answer = Answer(NO)
            for action in actions:
                answer = better(answer, self.settle(evaluations.get((action, target.arn)), action))
            if target_is_admin:
                answer = capped(answer, target)
            if answer.value != NO:
                self.note(answer)
                entries.append({"path": path, "answer": answer.value, "target": target.arn, "target_is_admin": target_is_admin,
                                "needs": actions})
        return entries or [{"path": path, "answer": NO}]

    def trust_answer(self, role: Principal) -> Answer:
        """Whether a role's trust policy lets this identity in. CANNOT_TELL without a reason: only through the account,
        so the identity's own policy decides."""
        account_root = f"arn:aws:iam::{self.account.account_id}:root"
        allowed_directly = allowed_by_account = allowed_with_condition = denied_with_condition = False
        for statement in statements(role.trust):
            if not statement_covers(statement, "sts:AssumeRole"):
                continue
            named = principals_named(statement)
            names_it = any(names_principal(item, self.principal) for item in named) or "NotPrincipal" in statement
            names_account = self.account.account_id in named or account_root in named
            if not (names_it or names_account):
                continue
            if statement.get("Effect") == "Deny":
                if "Condition" not in statement:
                    return Answer(NO)
                denied_with_condition = True  # may or may not apply
            elif "Condition" in statement:
                allowed_with_condition = True
            else:
                allowed_directly = allowed_directly or names_it
                allowed_by_account = allowed_by_account or names_account
        if not (allowed_directly or allowed_by_account or allowed_with_condition):
            return Answer(NO)
        if allowed_with_condition or denied_with_condition:
            return Answer(CANNOT_TELL, {"code": "missing_condition_value", "detail": f"role {role.name}'s trust policy has conditions"})
        if allowed_directly:
            return Answer(YES)
        return Answer(CANNOT_TELL) if allowed_by_account else Answer(NO)

    def escalation(self) -> list[dict]:
        others = lambda principals: [item for item in principals.values() if item.arn != self.principal.arn]  # noqa: E731
        admin_users = [user for user in others(self.account.users) if is_static_admin(user)]
        admin_roles = [role for role in others(self.account.roles) if is_static_admin(role)]
        admin_groups = [group for group in self.account.groups.values() if is_static_admin(group)]
        entries: list[dict] = []

        on_users = self.ask(["iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"], [user.arn for user in admin_users])
        entries += self.per_target("create_access_key", ["iam:CreateAccessKey"], admin_users, on_users)
        entries += self.per_target("set_login_password", ["iam:CreateLoginProfile", "iam:UpdateLoginProfile"], admin_users, on_users)

        # Giving itself a policy: on itself, on its groups, or by joining an admin group.
        own_actions = (["iam:AttachUserPolicy", "iam:PutUserPolicy"] if self.principal.kind == "user"
                       else ["iam:AttachRolePolicy", "iam:PutRolePolicy"])
        own_groups = [self.account.groups[arn] for arn in self.principal.groups if arn in self.account.groups]
        on_self = self.ask(own_actions, [self.principal.arn])
        on_groups = self.ask(["iam:AttachGroupPolicy", "iam:PutGroupPolicy"], [group.arn for group in own_groups])
        joining = self.ask(["iam:AddUserToGroup"], [group.arn for group in admin_groups]) if self.principal.kind == "user" else {}
        granting = (self.per_target("grant_own_policy", own_actions, [self.principal], on_self, target_is_admin=False)
                    + self.per_target("grant_own_policy", ["iam:AttachGroupPolicy", "iam:PutGroupPolicy"], own_groups, on_groups, False)
                    + self.per_target("grant_own_policy", ["iam:AddUserToGroup"], admin_groups, joining))
        entries += [entry for entry in granting if entry["answer"] != NO] or [{"path": "grant_own_policy", "answer": NO}]

        own_policies = list(dict.fromkeys(policy.arn for policy in self.principal.policies if policy.is_customer_managed and policy.arn))
        editing = self.ask(["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], own_policies)
        edit_entries = []
        for policy_arn in own_policies:
            answer = better(self.settle(editing.get(("iam:CreatePolicyVersion", policy_arn)), "iam:CreatePolicyVersion"),
                            self.settle(editing.get(("iam:SetDefaultPolicyVersion", policy_arn)), "iam:SetDefaultPolicyVersion"))
            if answer.value != NO:
                self.note(answer)
                edit_entries.append({"path": "edit_own_policy", "answer": answer.value, "target": policy_arn, "target_is_admin": False,
                                     "needs": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"]})
        entries += edit_entries or [{"path": "edit_own_policy", "answer": NO}]

        on_roles = self.ask(["iam:UpdateAssumeRolePolicy", "sts:AssumeRole", "iam:PassRole"], [role.arn for role in admin_roles])
        entries += self.per_target("open_role_trust", ["iam:UpdateAssumeRolePolicy"], admin_roles, on_roles)

        assuming = []
        for role in admin_roles:
            trust = self.trust_answer(role)
            evaluation = on_roles.get(("sts:AssumeRole", role.arn))
            if trust.value == YES:
                # Named in the role's own trust policy, so its identity policy doesn't need to allow it. Only a deny stops it.
                is_denied = evaluation is not None and evaluation.decision == EXPLICIT_DENY
                answer = Answer(NO) if is_denied else Answer(YES, because=(f"role {role.name}'s trust policy",))
            elif trust.value == CANNOT_TELL and trust.unknown is None:
                answer = self.settle(evaluation, "sts:AssumeRole")  # trusted through the account: its own policy decides
            else:
                answer = trust
            answer = capped(answer, role)
            if answer.value != NO:
                self.note(answer)
                assuming.append({"path": "assume_role", "answer": answer.value, "target": role.arn, "target_is_admin": True,
                                 "needs": ["sts:AssumeRole"]})
        entries += assuming or [{"path": "assume_role", "answer": NO}]

        starters = sorted({COMPUTE_STARTERS[service] for role in admin_roles for statement in statements(role.trust)
                           for service in principals_named(statement) if service in COMPUTE_STARTERS})
        starting = self.ask(starters + ["lambda:UpdateFunctionCode"], ["*"])
        passing = []
        for role in admin_roles:
            services = [service for statement in statements(role.trust) if statement.get("Effect") == "Allow"
                        for service in principals_named(statement) if service in COMPUTE_STARTERS]
            if not services:
                continue
            start = Answer(NO)
            for service in services:
                start = better(start, self.settle(starting.get((COMPUTE_STARTERS[service], "*")), COMPUTE_STARTERS[service], made_up_name=True))
            answer = capped(both(self.settle(on_roles.get(("iam:PassRole", role.arn)), "iam:PassRole"), start), role)
            if answer.value != NO:
                self.note(answer)
                passing.append({"path": "pass_role_to_compute", "answer": answer.value, "target": role.arn, "target_is_admin": True,
                                "needs": ["iam:PassRole", *[COMPUTE_STARTERS[service] for service in services]]})
        entries += passing or [{"path": "pass_role_to_compute", "answer": NO}]

        lambda_roles = [role for role in admin_roles if any("lambda.amazonaws.com" in principals_named(statement)
                                                             for statement in statements(role.trust))]
        update_code = self.settle(starting.get(("lambda:UpdateFunctionCode", "*")), "lambda:UpdateFunctionCode", made_up_name=True)
        if lambda_roles and update_code.value != NO:
            # Functions aren't listed, so which of them runs with the admin role can't be told.
            self.note(Answer(CANNOT_TELL, {"code": "not_supported", "detail": "Lambda functions aren't listed, so it can't tell "
                                                                              "which runs with an admin role"}))
            entries.append({"path": "update_function_code", "answer": CANNOT_TELL, "target": lambda_roles[0].arn,
                            "target_is_admin": True, "needs": ["lambda:UpdateFunctionCode"]})
        else:
            entries.append({"path": "update_function_code", "answer": NO})
        return entries


def access_entry(service: str, action: str, answers: list[tuple[str, bool, Answer]], unread: bool) -> dict:
    """One line such as 'read 3 of 12 secrets', from the answer for each resource."""
    yes = [(name, sensitive, answer) for name, sensitive, answer in answers if answer.value == YES]
    unsure = any(answer.value == CANNOT_TELL for _, _, answer in answers)
    value = YES if yes else (CANNOT_TELL if unsure or unread else NO)
    because = list(dict.fromkeys(label for _, _, answer in yes for label in answer.because))[:10]
    return {"service": service, "action": action, "answer": value, "count": len(yes), "total": len(answers),
            "sensitive": sum(sensitive for _, sensitive, _ in yes),
            "resources": [name[:1024] for name, _, _ in yes][:MAXIMUM_NAMES], "because": [label[:300] for label in because]}


def check_principal(principal: Principal, account: Account, simulator: Simulator, known_admin: bool = False) -> dict:
    """The is_admin, access, escalation, unknown and complete fields of one identity's answer. known_admin: the root
    user, which the simulator can't be asked about."""
    check = Check(principal, account, simulator)
    admin = YES if known_admin else check.is_admin()
    parts = (("s3", check.bucket_answers if admin != YES else None, account.buckets),
             ("secretsmanager", check.secret_answers if admin != YES else None, account.secrets),
             ("rds", check.database_answers if admin != YES else None, account.databases))
    access = []
    for service, answer_each, resources in parts:
        unread = service in account.unread
        if unread:
            check.note(Answer(CANNOT_TELL, {"code": "call_failed", "detail": f"{service} couldn't be read in every region"}))
        if answer_each is None:  # an administrator can do it all
            names = [getattr(resource, "name", "") for resource in resources]
            sensitive = [service == "secretsmanager" or is_sensitive(getattr(resource, "tags", {})) for resource in resources]
            answers = [(name, flag, Answer(YES, because=("administrator",))) for name, flag in zip(names, sensitive, strict=True)]
            access += [access_entry(service, "read", answers, unread), access_entry(service, "destroy", answers, unread)]
            continue
        found = answer_each()
        access.append(access_entry(service, "read", [(name, sensitive, read) for name, sensitive, read, _ in found], unread))
        access.append(access_entry(service, "destroy", [(name, sensitive, destroy) for name, sensitive, _, destroy in found], unread))
    escalation = [] if admin == YES else check.escalation()
    if "iam" in account.unread:
        check.note(Answer(CANNOT_TELL, {"code": "call_failed", "detail": "IAM couldn't be read, so stronger users and roles aren't known"}))
    if principal.kind == "role":
        check.unknown.append({"code": "session_may_be_narrower", "detail": "a session can carry extra limits, so this is the most it can do"})
    blocking = [entry for entry in check.unknown if entry["code"] != "session_may_be_narrower"]
    complete = (admin != CANNOT_TELL and not blocking and all(entry["answer"] != CANNOT_TELL for entry in access)
                and all(entry["answer"] != CANNOT_TELL for entry in escalation))
    return {"is_admin": admin, "access": access, "escalation": escalation, "unknown": check.unknown, "complete": complete}


def find_principal(account: Account, kind: str, value: str = "", role_name: str = "", user_name: str = "") -> Principal | None:
    if user_name:
        return account.user_named(user_name)
    if kind == "role_arn":
        return account.roles.get(value) or account.role_named(value.rsplit("/", 1)[-1])
    if kind == "sso_role":
        pattern = re.compile(SSO_ROLE_PATTERN.format(name=re.escape(role_name)))
        return next((role for role in account.roles.values() if pattern.fullmatch(role.name)), None)
    if kind == "login_session":
        resource = value.split(":", 5)[5] if value.count(":") >= 5 else ""
        if resource.startswith("user/"):
            return account.user_named(resource.rsplit("/", 1)[-1])
        if resource.startswith(("assumed-role/", "role/")):
            return account.role_named(resource.split("/")[1])
    return None
