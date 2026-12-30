import os
import unittest
import uuid
from dataclasses import replace
from unittest.mock import mock_open, patch

import pg8000.dbapi

with patch(
    "builtins.open",
    mock_open(read_data='{"secret_prefix": "", "ecs_cluster": "", "groups": {}}'),
):
    import handler as bootstrap


def make_group(**changes):
    return replace(
        bootstrap.Group(
            engine="postgres",
            database="postgres",
            schemas=["inherit_test"],
            privileges=["SELECT"],
            system_schemas=[],
            system_routines=[],
            global_privileges=[],
            username=f"proxy_{uuid.uuid4().hex[:12]}",
            host_pattern=None,
            datasources={},
            postgres_role="app_read",
        ),
        **changes,
    )


class PostgresRoleValidationTest(unittest.TestCase):
    def test_role_mode_rejects_mysql_self_membership_and_sql_fragments(self):
        for group in (
            make_group(engine="mysql"),
            make_group(username="app_read"),
            make_group(postgres_role='app_read"; SELECT 1'),
            make_group(postgres_role="x" * 64),
            make_group(postgres_role=""),
            make_group(postgres_role=None, postgres_role_create=True),
            make_group(postgres_role_database_privileges=["CREATE"]),
            make_group(postgres_role_create=True, postgres_role_database_privileges=["ALL"]),
            make_group(
                postgres_role_create=True,
                postgres_role_database_privileges=["CREATE; DROP DATABASE postgres"],
            ),
        ):
            with self.subTest(group=group), self.assertRaises(bootstrap.BootstrapError):
                bootstrap._validate(group, bootstrap.Secret("local-test-password"))


@unittest.skipUnless(
    os.environ.get("POSTGRES_TEST_PORT"),
    "set POSTGRES_TEST_PORT for an isolated PostgreSQL 16 instance",
)
class PostgresRoleIntegrationTest(unittest.TestCase):
    password = "local-bootstrap-test"

    @classmethod
    def connect(cls, username="postgres", password=None):
        return pg8000.dbapi.connect(
            host="127.0.0.1",
            port=int(os.environ["POSTGRES_TEST_PORT"]),
            database="postgres",
            user=username,
            password=password or cls.password,
            ssl_context=False,
        )

    @classmethod
    def setUpClass(cls):
        with cls.connect() as connection:
            cursor = connection.cursor()
            for name in ("app_owner", "app_read", "app_rw", "ungranted_role"):
                cursor.execute(f"CREATE ROLE {name} NOLOGIN")
            for name, attribute in (
                ("bootstrap_master", "CREATEROLE"),
                ("direct_master", "CREATEROLE CREATEDB"),
                ("limited_master", "NOCREATEROLE"),
                ("noadmin_master", "CREATEROLE"),
            ):
                cursor.execute(
                    f"CREATE ROLE {name} LOGIN {attribute} PASSWORD '{cls.password}'"
                )
            cursor.execute(
                "GRANT app_read, app_rw, ungranted_role TO bootstrap_master WITH ADMIN TRUE"
            )
            # The RDS master owns the database it creates, so CREATE SCHEMA is its to run.
            cursor.execute("GRANT CREATE ON DATABASE postgres TO bootstrap_master WITH GRANT OPTION")
            cursor.execute(
                "GRANT app_owner TO direct_master WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"
            )
            cursor.execute(
                "GRANT CONNECT ON DATABASE postgres TO direct_master WITH GRANT OPTION"
            )
            cursor.execute("CREATE SCHEMA inherit_test AUTHORIZATION app_owner")
            cursor.execute("SET ROLE app_owner")
            cursor.execute(
                "CREATE TABLE inherit_test.users (id serial PRIMARY KEY, value text)"
            )
            cursor.execute("INSERT INTO inherit_test.users (value) VALUES ('fixture')")
            cursor.execute(
                "GRANT USAGE ON SCHEMA inherit_test TO app_read, app_rw, ungranted_role"
            )
            cursor.execute(
                "GRANT SELECT ON ALL TABLES IN SCHEMA inherit_test TO app_read"
            )
            cursor.execute(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA inherit_test TO app_rw"
            )
            cursor.execute(
                "GRANT USAGE ON ALL SEQUENCES IN SCHEMA inherit_test TO app_rw"
            )
            cursor.execute(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA inherit_test GRANT SELECT ON TABLES TO app_read"
            )
            cursor.execute(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA inherit_test GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_rw"
            )
            cursor.execute(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA inherit_test GRANT USAGE ON SEQUENCES TO app_rw"
            )
            connection.commit()

    def provision(self, group, master="bootstrap_master", password=None):
        grants, _ = self.apply(
            group, master, bootstrap.Secret(password or self.password)
        )
        return grants

    def grants(self, group, master="bootstrap_master"):
        return self.apply(group, master, None)

    def apply(self, group, master, password):
        with patch.object(bootstrap, "_tls_context", return_value=False):
            return bootstrap._provision_postgres(
                group,
                "127.0.0.1",
                int(os.environ["POSTGRES_TEST_PORT"]),
                bootstrap.MasterCredential(master, bootstrap.Secret(self.password)),
                password,
            )

    def query(self, sql, parameters=()):
        with self.connect() as connection:
            cursor = connection.cursor()
            cursor.execute(sql, parameters)
            return [list(row) for row in cursor.fetchall()]

    def assert_absent(self, group):
        self.assertEqual(
            self.query(
                "SELECT rolname FROM pg_roles WHERE rolname = %s", (group.username,)
            ),
            [],
        )

    def test_read_role_login_and_rotation_preserve_membership_and_object_acls(self):
        group = make_group()
        before = self.query(
            "SELECT relname, relowner, relacl::text FROM pg_class WHERE relnamespace = 'inherit_test'::regnamespace ORDER BY relname"
        )
        self.provision(group)
        with self.connect(group.username) as connection:
            cursor = connection.cursor()
            cursor.execute("SELECT value FROM inherit_test.users")
            self.assertEqual(cursor.fetchone()[0], "fixture")
            with self.assertRaises(pg8000.dbapi.DatabaseError) as failure:
                cursor.execute(
                    "INSERT INTO inherit_test.users (value) VALUES ('denied')"
                )
            self.assertEqual(failure.exception.args[0]["C"], "42501")
        rotated = "local-rotated-test-password"
        self.provision(group, password=rotated)
        with self.connect(group.username, rotated) as connection:
            connection.cursor().execute("SELECT value FROM inherit_test.users")
        with self.assertRaises(pg8000.dbapi.DatabaseError):
            self.connect(group.username)
        self.assertEqual(
            before,
            self.query(
                "SELECT relname, relowner, relacl::text FROM pg_class WHERE relnamespace = 'inherit_test'::regnamespace ORDER BY relname"
            ),
        )
        self.assertEqual(
            self.query(
                "SELECT r.rolname, a.inherit_option, a.set_option, a.admin_option FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid WHERE a.member = (SELECT oid FROM pg_roles WHERE rolname = %s)",
                (group.username,),
            ),
            [["app_read", True, True, False]],
        )

    def test_write_role_uses_sequences_and_future_owner_defaults_without_ddl(self):
        group = make_group(
            postgres_role="app_rw",
            privileges=["SELECT", "INSERT", "UPDATE", "DELETE"],
        )
        self.provision(group)
        with self.connect(group.username) as connection:
            cursor = connection.cursor()
            cursor.execute(
                "INSERT INTO inherit_test.users (value) VALUES ('write') RETURNING id"
            )
            row_id = cursor.fetchone()[0]
            cursor.execute(
                "UPDATE inherit_test.users SET value = 'updated' WHERE id = %s",
                (row_id,),
            )
            cursor.execute(
                "DELETE FROM inherit_test.users WHERE id = %s RETURNING id", (row_id,)
            )
            self.assertEqual(cursor.fetchone()[0], row_id)
            connection.commit()
            with self.assertRaises(pg8000.dbapi.DatabaseError) as failure:
                cursor.execute("CREATE TABLE inherit_test.denied (id int)")
            self.assertEqual(failure.exception.args[0]["C"], "42501")
        with self.connect() as connection:
            cursor = connection.cursor()
            cursor.execute("SET ROLE app_owner")
            cursor.execute(
                "CREATE TABLE inherit_test.future_table (id serial PRIMARY KEY)"
            )
            connection.commit()
        with self.connect(group.username) as connection:
            cursor = connection.cursor()
            cursor.execute(
                "INSERT INTO inherit_test.future_table DEFAULT VALUES RETURNING id"
            )
            self.assertGreater(cursor.fetchone()[0], 0)

    def test_created_owner_role_owns_the_schema_and_grants_ddl(self):
        suffix = uuid.uuid4().hex[:8]
        group = make_group(
            postgres_role=f"owner_{suffix}",
            postgres_role_create=True,
            postgres_role_database_privileges=["CREATE"],
            schemas=[f"created_{suffix}"],
        )
        grants = self.provision(group)
        self.assertEqual(
            grants[:3],
            [
                f"CREATE ROLE owner_{suffix}",
                f"GRANT CREATE ON DATABASE postgres TO owner_{suffix}",
                f"CREATE SCHEMA created_{suffix} OWNER owner_{suffix}",
            ],
        )
        self.assertEqual(
            self.query(
                "SELECT rolcanlogin FROM pg_roles WHERE rolname = %s", (group.postgres_role,)
            ),
            [[False]],
        )
        with self.connect(group.username) as connection:
            cursor = connection.cursor()
            cursor.execute(f"CREATE TABLE created_{suffix}.t (id serial PRIMARY KEY, v text)")
            cursor.execute(f"INSERT INTO created_{suffix}.t (v) VALUES ('x') RETURNING id")
            self.assertEqual(cursor.fetchone()[0], 1)
            cursor.execute(f"ALTER TABLE created_{suffix}.t ADD COLUMN w int")
            cursor.execute(f"DROP TABLE created_{suffix}.t")
            # A trusted extension needs CREATE on the database, which the owner role carries.
            cursor.execute(f"CREATE EXTENSION btree_gist SCHEMA created_{suffix}")
            cursor.execute("DROP EXTENSION btree_gist")
            connection.commit()
        # A second run finds both in place and creates nothing.
        self.assertEqual(self.provision(group)[:1], [f"ROLE owner_{suffix}: INHERIT TRUE, SET TRUE, ADMIN FALSE"])
        # The master keeps only the ADMIN membership CREATE ROLE gave it; the SET grant used for
        # CREATE SCHEMA AUTHORIZATION is gone.
        self.assertEqual(
            self.query(
                "SELECT a.admin_option, a.inherit_option, a.set_option"
                " FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid"
                " JOIN pg_roles m ON m.oid = a.member"
                " WHERE r.rolname = %s AND m.rolname = 'bootstrap_master'",
                (group.postgres_role,),
            ),
            [[True, False, False]],
        )

    def test_created_schema_leaves_no_membership_when_admin_comes_through_another_role(
        self,
    ):
        suffix = uuid.uuid4().hex[:8]
        owner, admin = f"via_owner_{suffix}", f"via_admin_{suffix}"
        self.superuser(
            f"CREATE ROLE {owner} NOLOGIN",
            f"CREATE ROLE {admin} NOLOGIN",
            f"GRANT {owner} TO {admin} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            f"GRANT {admin} TO bootstrap_master",
        )
        self.addCleanup(
            self.superuser,
            f"DROP OWNED BY {owner}, {admin} CASCADE",
            f"DROP ROLE {owner}, {admin}",
        )
        group = make_group(
            postgres_role=owner, postgres_role_create=True, schemas=[f"via_{suffix}"]
        )

        self.provision(group)

        self.assertEqual(
            self.query(
                "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = %s",
                (f"via_{suffix}",),
            ),
            [[owner]],
        )
        self.assertEqual(self.master_rows_in(owner), [])

    def test_created_schema_restores_the_membership_row_it_turned_set_on_in(self):
        suffix = uuid.uuid4().hex[:8]
        owner = f"kept_owner_{suffix}"
        self.superuser(
            f"CREATE ROLE {owner} NOLOGIN",
            f"GRANT {owner} TO bootstrap_master WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
        )
        self.addCleanup(
            self.superuser, f"DROP OWNED BY {owner} CASCADE", f"DROP ROLE {owner}"
        )
        with self.connect("bootstrap_master") as connection:
            connection.cursor().execute(
                f"GRANT {owner} TO bootstrap_master WITH INHERIT TRUE, SET FALSE"
            )
            connection.commit()
        rows = [
            ["bootstrap_master", False, True, False],
            ["postgres", True, False, False],
        ]
        self.assertEqual(self.master_rows_in(owner), rows)
        group = make_group(
            postgres_role=owner, postgres_role_create=True, schemas=[f"kept_{suffix}"]
        )

        self.assertIn(f"CREATE SCHEMA kept_{suffix} OWNER {owner}", self.provision(group))

        self.assertEqual(self.master_rows_in(owner), rows)

    def master_rows_in(self, role):
        return self.query(
            "SELECT pg_get_userbyid(grantor), admin_option, inherit_option, set_option"
            " FROM pg_auth_members WHERE roleid = %s::regrole"
            " AND member = 'bootstrap_master'::regrole ORDER BY 1",
            (role,),
        )

    def test_created_owner_role_gets_no_database_privilege_unless_listed(self):
        suffix = uuid.uuid4().hex[:8]
        group = make_group(
            postgres_role=f"bare_{suffix}",
            postgres_role_create=True,
            schemas=[f"bare_{suffix}"],
        )
        grants = self.provision(group)
        self.assertFalse(any("ON DATABASE" in grant for grant in grants))
        self.assertEqual(
            self.query(
                "SELECT has_database_privilege(%s, current_database(), 'CREATE')",
                (group.postgres_role,),
            ),
            [[False]],
        )

    def test_existing_schema_with_another_owner_is_refused(self):
        suffix = uuid.uuid4().hex[:8]
        with self.connect() as connection:
            cursor = connection.cursor()
            cursor.execute(f"CREATE SCHEMA foreign_{suffix}")
            connection.commit()
        group = make_group(
            postgres_role=f"owner_{suffix}",
            postgres_role_create=True,
            schemas=[f"foreign_{suffix}"],
        )
        with self.assertRaisesRegex(bootstrap.BootstrapError, "is owned by 'postgres'"):
            self.provision(group)
        self.assert_absent(group)
        self.assertEqual(
            self.query("SELECT 1 FROM pg_roles WHERE rolname = %s", (group.postgres_role,)), []
        )

    def test_failed_schema_creation_reports_its_own_error(self):
        suffix = uuid.uuid4().hex[:8]
        group = make_group(
            postgres_role=f"owner_{suffix}",
            postgres_role_create=True,
            schemas=[f"denied_{suffix}"],
        )
        with self.assertRaisesRegex(Exception, "permission denied for database"):
            self.provision(group, master="noadmin_master")
        self.assertEqual(
            self.query("SELECT 1 FROM pg_roles WHERE rolname = %s", (group.postgres_role,)), []
        )

    def test_missing_createrole_fails_before_creating_a_login(self):
        group = make_group()
        with self.assertRaisesRegex(
            bootstrap.BootstrapError, "master needs CREATEROLE"
        ):
            self.provision(group, master="limited_master")
        self.assert_absent(group)

    def test_missing_admin_option_rolls_back_new_login(self):
        group = make_group()
        with self.assertRaises(pg8000.dbapi.DatabaseError) as failure:
            self.provision(group, master="noadmin_master")
        self.assertEqual(failure.exception.args[0]["C"], "42501")
        self.assert_absent(group)

    def test_missing_role_or_incomplete_access_leaves_no_login(self):
        for role in ("missing_role", "ungranted_role"):
            group = make_group(postgres_role=role)
            with self.subTest(role=role), self.assertRaises(bootstrap.BootstrapError):
                self.provision(group)
            self.assert_absent(group)

    def test_unexpected_membership_is_preserved_and_password_is_not_rotated(self):
        group = make_group()
        with self.connect() as connection:
            cursor = connection.cursor()
            cursor.execute(
                f"CREATE ROLE {group.username} LOGIN PASSWORD '{self.password}'"
            )
            cursor.execute(f"GRANT app_rw TO {group.username}")
            connection.commit()
        with self.assertRaisesRegex(
            bootstrap.BootstrapError, "unexpected role membership"
        ):
            self.provision(group, password="unused-new-password")
        with self.connect(group.username) as connection:
            cursor = connection.cursor()
            cursor.execute("SELECT pg_has_role(CURRENT_USER, 'app_rw', 'USAGE')")
            self.assertTrue(cursor.fetchone()[0])

    def test_inspection_uses_read_only_transaction_and_returns_no_password_columns(
        self,
    ):
        group = make_group()
        master = bootstrap.MasterCredential(
            "limited_master", bootstrap.Secret(self.password)
        )
        with (
            patch.object(bootstrap, "_group", return_value=group),
            patch.object(
                bootstrap,
                "_resolve",
                return_value=(
                    "127.0.0.1",
                    int(os.environ["POSTGRES_TEST_PORT"]),
                    set(),
                    master,
                ),
            ),
            patch.object(bootstrap, "_tls_context", return_value=False),
        ):
            result = bootstrap.handler(
                {"action": "inspect-postgres-roles", "group": "test"}, None
            )
            self.assertEqual(result["current_user"], "limited_master")
            self.assertNotIn("password", str(result).lower())
            with (
                patch.object(
                    bootstrap,
                    "_postgres_role_state",
                    side_effect=lambda cursor: cursor.execute(
                        "CREATE TABLE inherit_test.forbidden (id int)"
                    ),
                ),
                self.assertRaisesRegex(
                    bootstrap.BootstrapError, "read-only transaction"
                ),
            ):
                bootstrap._inspect_postgres_roles({"group": "test"})

    def stored_password(self, group):
        return self.query(
            "SELECT rolpassword FROM pg_authid WHERE rolname = %s", (group.username,)
        )

    def memberships(self, group):
        return self.query(
            "SELECT r.rolname FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid"
            " WHERE a.member = (SELECT oid FROM pg_roles WHERE rolname = %s)"
            " ORDER BY r.rolname",
            (group.username,),
        )

    def superuser(self, *statements):
        with self.connect() as connection:
            cursor = connection.cursor()
            for sql in statements:
                cursor.execute(sql)
            connection.commit()

    def direct_group(self):
        self.superuser(
            "CREATE SCHEMA IF NOT EXISTS direct_test AUTHORIZATION app_owner",
            "CREATE TABLE IF NOT EXISTS direct_test.items (id int)",
            "ALTER TABLE direct_test.items OWNER TO app_owner",
            "CREATE TABLE IF NOT EXISTS direct_test.others (id int)",
            "ALTER TABLE direct_test.others OWNER TO app_owner",
        )
        return make_group(postgres_role=None, schemas=["direct_test"])

    def test_inherited_grants_restore_a_revoked_membership_without_rotation(self):
        group = make_group()
        self.provision(group)
        stored = self.stored_password(group)
        with self.connect(group.username) as live:
            cursor = live.cursor()
            self.superuser(
                f"REVOKE app_read FROM {group.username} GRANTED BY bootstrap_master"
            )
            self.assertEqual(self.memberships(group), [])

            grants, added = self.grants(group)

            self.assertEqual(
                added, ["ROLE app_read: INHERIT TRUE, SET TRUE, ADMIN FALSE"]
            )
            self.assertEqual(grants, added)
            cursor.execute("SELECT value FROM inherit_test.users")
        self.assertEqual(self.stored_password(group), stored)
        self.assertEqual(self.memberships(group), [["app_read"]])
        self.assertEqual(self.grants(group)[1], [])

    def test_inherited_grants_refuse_an_extra_membership_like_provision(self):
        group = make_group()
        self.provision(group)
        self.superuser(f"GRANT ungranted_role TO {group.username}")
        with self.assertRaisesRegex(
            bootstrap.BootstrapError, "unexpected role membership"
        ):
            self.grants(group)
        self.assertEqual(self.memberships(group), [["app_read"], ["ungranted_role"]])

    def test_inherited_grants_refuse_a_missing_role(self):
        group = make_group()
        with self.assertRaisesRegex(bootstrap.BootstrapError, "does not exist"):
            self.grants(group)
        self.assert_absent(group)

    def test_direct_grants_restore_a_revoked_table_privilege_without_rotation(self):
        group = self.direct_group()
        self.provision(group, master="postgres")
        stored = self.stored_password(group)
        with self.connect(group.username) as live:
            cursor = live.cursor()
            cursor.execute("SELECT count(*) FROM direct_test.items")
            self.superuser(f"REVOKE SELECT ON direct_test.items FROM {group.username}")
            self.assertEqual(
                self.query(
                    "SELECT has_table_privilege(%s, 'direct_test.items', 'SELECT')",
                    (group.username,),
                ),
                [[False]],
            )

            _, added = self.grants(group, master="postgres")

            self.assertEqual(added, ["SELECT ON direct_test.items"])
            cursor.execute("SELECT count(*) FROM direct_test.items")
        self.assertEqual(self.stored_password(group), stored)

    def test_direct_grants_keep_an_extra_membership_that_provision_removes(self):
        group = self.direct_group()
        self.provision(group, master="postgres")
        self.superuser(f"GRANT ungranted_role TO {group.username}")

        _, added = self.grants(group, master="postgres")
        self.assertEqual(added, [])
        self.assertEqual(self.memberships(group), [["ungranted_role"]])

        self.provision(group, master="postgres")
        self.assertEqual(self.memberships(group), [])

    def test_direct_grants_refuse_a_missing_role(self):
        group = self.direct_group()
        with self.assertRaisesRegex(bootstrap.BootstrapError, "does not exist"):
            self.grants(group, master="postgres")
        self.assert_absent(group)

    def test_direct_grants_report_drift_to_a_master_that_is_not_superuser(self):
        self.addCleanup(self.drop_master_self_grants)
        group = self.direct_group()
        self.assertIn(
            "direct_test: SELECT", self.provision(group, master="direct_master")
        )
        self.assert_master_keeps_only_its_admin_row()
        self.superuser(
            f"REVOKE SELECT ON direct_test.items FROM {group.username}",
            "ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA direct_test"
            f" REVOKE SELECT ON TABLES FROM {group.username}",
            f"REVOKE USAGE ON SCHEMA direct_test FROM {group.username}",
        )
        self.assertEqual(
            self.query(
                "SELECT has_schema_privilege(%s, 'direct_test', 'USAGE')",
                (group.username,),
            ),
            [[False]],
        )

        grants, added = self.grants(group, master="direct_master")

        self.assertIn("direct_test: SELECT", grants)
        self.assertEqual(
            added,
            [
                "DEFAULT SELECT ON TABLES FOR app_owner IN direct_test",
                "SELECT ON direct_test.items",
                "USAGE ON SCHEMA direct_test",
            ],
        )
        self.assertEqual(self.grants(group, master="direct_master")[1], [])
        self.assert_master_keeps_only_its_admin_row()

    def test_direct_provision_strips_a_membership_another_grantor_recorded(self):
        self.addCleanup(self.drop_master_self_grants)
        group = self.direct_group()
        self.provision(group, master="direct_master")
        self.superuser(
            "CREATE ROLE strip_grantor NOLOGIN",
            "GRANT app_owner TO strip_grantor WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            "GRANT strip_grantor TO direct_master",
            f"GRANT app_owner TO {group.username} GRANTED BY strip_grantor",
        )
        self.addCleanup(
            self.superuser,
            f"REVOKE app_owner FROM {group.username} GRANTED BY strip_grantor",
            "DROP ROLE strip_grantor",
        )
        self.assertEqual(self.memberships(group), [["app_owner"]])

        self.provision(group, master="direct_master")

        self.assertEqual(self.memberships(group), [])
        self.assert_master_keeps_only_its_admin_row()

    def test_direct_provision_strips_a_membership_an_owner_it_only_administers_granted(
        self,
    ):
        self.addCleanup(self.drop_master_self_grants)
        group = self.direct_group()
        self.provision(group, master="direct_master")
        self.superuser(
            "CREATE ROLE lent_role NOLOGIN",
            "GRANT lent_role TO direct_master WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            "GRANT lent_role TO app_owner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            f"GRANT lent_role TO {group.username} GRANTED BY app_owner",
        )
        self.addCleanup(
            self.superuser,
            f"REVOKE lent_role FROM {group.username} GRANTED BY app_owner",
            "DROP ROLE lent_role",
        )
        self.assertEqual(self.memberships(group), [["lent_role"]])

        self.provision(group, master="direct_master")

        self.assertEqual(self.memberships(group), [])
        self.assert_master_keeps_only_its_admin_row()

    def test_direct_provision_fails_on_a_membership_it_cannot_strip(self):
        self.addCleanup(self.drop_master_self_grants)
        group = self.direct_group()
        self.provision(group, master="direct_master")
        stored = self.stored_password(group)
        self.superuser(f"GRANT app_owner TO {group.username}")
        self.addCleanup(self.superuser, f"REVOKE app_owner FROM {group.username}")

        with self.assertRaises(bootstrap.BootstrapError) as failure:
            self.provision(group, master="direct_master", password="rotated-password")

        self.assertEqual(
            str(failure.exception),
            "the master cannot borrow these grantors of memberships the account holds"
            ' (app_owner from postgres): postgres (permission denied to grant role "postgres"'
            " [42501]: Only roles with the SUPERUSER attribute may grant roles with the"
            " SUPERUSER attribute.)",
        )
        self.assertEqual(self.memberships(group), [["app_owner"]])
        self.assertEqual(self.stored_password(group), stored)

    def test_direct_provision_unwinds_owners_whose_admin_comes_through_another_role(
        self,
    ):
        self.addCleanup(self.drop_master_self_grants)
        self.superuser(
            "CREATE ROLE chain_a NOLOGIN",
            "CREATE ROLE chain_b NOLOGIN",
            "CREATE ROLE chain_c NOLOGIN",
            "CREATE ROLE chain_d NOLOGIN",
            "CREATE ROLE chain_admin NOLOGIN",
            "GRANT chain_b TO direct_master WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            "GRANT chain_a TO chain_b WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            "GRANT chain_d TO chain_b WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            "GRANT chain_c TO chain_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            "GRANT chain_admin TO direct_master",
            "CREATE SCHEMA chain_test AUTHORIZATION chain_b",
            "CREATE TABLE chain_test.a_items (id int)",
            "ALTER TABLE chain_test.a_items OWNER TO chain_a",
            "CREATE TABLE chain_test.b_items (id int)",
            "ALTER TABLE chain_test.b_items OWNER TO chain_b",
            "CREATE TABLE chain_test.c_items (id int)",
            "ALTER TABLE chain_test.c_items OWNER TO chain_c",
            "CREATE TABLE chain_test.d_items (id int)",
            "ALTER TABLE chain_test.d_items OWNER TO chain_d",
        )
        self.addCleanup(
            self.superuser,
            "DROP OWNED BY chain_a, chain_b, chain_c, chain_d, chain_admin CASCADE",
            "DROP ROLE chain_a, chain_b, chain_c, chain_d, chain_admin",
        )
        group = make_group(postgres_role=None, schemas=["chain_test"])

        self.provision(group, master="direct_master")

        for table in ("a_items", "b_items", "c_items", "d_items"):
            self.assertEqual(
                self.query(
                    "SELECT has_table_privilege(%s, %s, 'SELECT')",
                    (group.username, f"chain_test.{table}"),
                ),
                [[True]],
            )
        self.assertEqual(
            self.query(
                "SELECT r.rolname, pg_get_userbyid(a.grantor), a.inherit_option"
                " FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid"
                " WHERE a.member = 'direct_master'::regrole"
                " AND r.rolname LIKE 'chain%' ORDER BY 1"
            ),
            [["chain_admin", "postgres", True], ["chain_b", "postgres", False]],
        )

    def test_direct_provision_borrows_across_schemas_before_it_unwinds(self):
        self.addCleanup(self.drop_master_self_grants)
        self.superuser(
            "CREATE ROLE span_app NOLOGIN",
            "CREATE ROLE span_shared NOLOGIN",
            "GRANT span_app TO direct_master WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            "GRANT span_shared TO span_app WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            "CREATE SCHEMA span_one AUTHORIZATION span_app",
            "CREATE TABLE span_one.items (id int)",
            "ALTER TABLE span_one.items OWNER TO span_app",
            "CREATE SCHEMA span_two AUTHORIZATION span_shared",
            "CREATE TABLE span_two.items (id int)",
            "ALTER TABLE span_two.items OWNER TO span_shared",
        )
        self.addCleanup(
            self.superuser,
            "DROP OWNED BY span_app, span_shared CASCADE",
            "DROP ROLE span_app, span_shared",
        )
        group = make_group(postgres_role=None, schemas=["span_one", "span_two"])

        self.provision(group, master="direct_master")

        for schema in ("span_one", "span_two"):
            self.assertEqual(
                self.query(
                    "SELECT has_schema_privilege(%s, %s, 'USAGE'),"
                    " has_table_privilege(%s, %s, 'SELECT')",
                    (group.username, schema, group.username, f"{schema}.items"),
                ),
                [[True, True]],
            )
        self.assertEqual(
            self.query(
                "SELECT r.rolname, pg_get_userbyid(a.grantor), a.inherit_option"
                " FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid"
                " WHERE a.member = 'direct_master'::regrole"
                " AND r.rolname LIKE 'span%' ORDER BY 1"
            ),
            [["span_app", "postgres", False]],
        )

    def test_direct_provision_fails_on_an_owner_no_route_lets_it_borrow(self):
        self.superuser(
            "CREATE ROLE reach_owner NOLOGIN",
            "CREATE SCHEMA reach_test AUTHORIZATION reach_owner",
            "CREATE TABLE reach_test.items (id int)",
            "ALTER TABLE reach_test.items OWNER TO reach_owner",
        )
        self.addCleanup(
            self.superuser, "DROP OWNED BY reach_owner CASCADE", "DROP ROLE reach_owner"
        )
        group = make_group(postgres_role=None, schemas=["reach_test"])

        with self.assertRaises(bootstrap.BootstrapError) as failure:
            self.provision(group, master="direct_master")

        self.assertEqual(
            str(failure.exception),
            "the master cannot borrow these owner roles:"
            ' reach_owner (permission denied to grant role "reach_owner" [42501]:'
            ' Only roles with the ADMIN option on role "reach_owner" may grant this role.)',
        )
        self.assert_absent(group)

    def test_direct_provision_names_every_owner_it_could_not_borrow(self):
        self.superuser(
            "CREATE ROLE stuck_a NOLOGIN",
            "CREATE ROLE stuck_z NOLOGIN",
            "GRANT stuck_z TO direct_master WITH INHERIT FALSE, SET FALSE",
            "GRANT stuck_a TO stuck_z WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            "CREATE SCHEMA stuck_test AUTHORIZATION stuck_z",
            "CREATE TABLE stuck_test.a_items (id int)",
            "ALTER TABLE stuck_test.a_items OWNER TO stuck_a",
            "CREATE TABLE stuck_test.z_items (id int)",
            "ALTER TABLE stuck_test.z_items OWNER TO stuck_z",
        )
        self.addCleanup(
            self.superuser,
            "DROP OWNED BY stuck_a, stuck_z CASCADE",
            "DROP ROLE stuck_a, stuck_z",
        )
        group = make_group(postgres_role=None, schemas=["stuck_test"])

        with self.assertRaises(bootstrap.BootstrapError) as failure:
            self.provision(group, master="direct_master")

        self.assertRegex(
            str(failure.exception),
            r"^the master cannot borrow these owner roles:"
            r' stuck_a \((no possible grantors \[XX000\]|permission denied to grant role "stuck_a" \[42501\]'
            r': Only roles with the ADMIN option on role "stuck_a" may grant this role\.)\);'
            r' stuck_z \(permission denied to grant role "stuck_z" \[42501\]'
            r': Only roles with the ADMIN option on role "stuck_z" may grant this role\.\)$',
        )
        self.assert_absent(group)
        self.assertEqual(
            self.query(
                "SELECT r.rolname, pg_get_userbyid(a.grantor), a.inherit_option"
                " FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid"
                " WHERE a.member = 'direct_master'::regrole"
                " AND r.rolname LIKE 'stuck%' ORDER BY 1"
            ),
            [["stuck_z", "postgres", False]],
        )

    def drop_master_self_grants(self):
        self.superuser(
            *(
                f"REVOKE {role} FROM direct_master GRANTED BY {grantor}"
                for role, grantor in self.query(
                    "SELECT pg_get_userbyid(roleid), pg_get_userbyid(grantor)"
                    " FROM pg_auth_members WHERE member = 'direct_master'::regrole"
                    " AND grantor <> 'postgres'::regrole"
                )
            )
        )

    def assert_master_keeps_only_its_admin_row(self):
        self.assertEqual(
            self.query(
                "SELECT pg_get_userbyid(grantor), admin_option, inherit_option,"
                " set_option FROM pg_auth_members"
                " WHERE roleid = 'app_owner'::regrole"
                " AND member = 'direct_master'::regrole"
            ),
            [["postgres", True, False, False]],
        )

    def test_grants_leave_a_locked_role_locked(self):
        for group, master in (
            (make_group(), "bootstrap_master"),
            (self.direct_group(), "postgres"),
        ):
            with self.subTest(postgres_role=group.postgres_role):
                self.provision(group, master=master)
                self.superuser(f"ALTER ROLE {group.username} NOLOGIN")
                self.grants(group, master=master)
                self.assertEqual(
                    self.query(
                        "SELECT rolcanlogin FROM pg_roles WHERE rolname = %s",
                        (group.username,),
                    ),
                    [[False]],
                )

    def test_inherited_grants_report_nothing_when_another_grantor_holds_a_weaker_row(
        self,
    ):
        group = make_group()
        self.provision(group)
        self.superuser(
            f"GRANT app_read TO {group.username} WITH INHERIT FALSE, SET FALSE"
        )
        self.assertEqual(
            len(
                self.query(
                    "SELECT 1 FROM pg_auth_members"
                    " WHERE member = (SELECT oid FROM pg_roles WHERE rolname = %s)",
                    (group.username,),
                )
            ),
            2,
        )
        self.assertEqual(self.grants(group)[1], [])


if __name__ == "__main__":
    unittest.main()
