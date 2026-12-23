# The console's own certificate, found as the ALB's is. It must have been requested with export enabled:
# the control plane exports its key.
data "aws_acm_certificate" "tailnet" {
  count = local.tailnet_enabled ? 1 : 0

  domain      = var.console_hostname
  statuses    = ["ISSUED"]
  most_recent = true
}

# Resolved from the subnet IDs the module already takes, rather than a second CIDR variable a
# caller could let drift out of step with private_subnets.
data "aws_subnet" "private" {
  for_each = toset(var.private_subnets)
  id       = each.value
}

locals {
  athena_glue_guard_statements = {
    for key, ds in var.datasources : key => !ds.athena.lake_formation ? [] : [{
      actions   = ["lakeformation:GetDataAccess"]
      resources = ["*"]
    }] if ds.engine == "athena"
  }

  athena_glue_deny_policies = merge([
    for key, ds in local.serving_datasources : {
      for index, resources in chunklist(sort(distinct(ds.athena.denied_glue_resources)), 40) : "${key}/${index}" => {
        service   = "proxy-${key}"
        resources = [for resource in resources : "arn:aws:glue:${local.aws_region}:${local.aws_account_id}:${resource}"]
      }
    } if ds.engine == "athena"
  ]...)

  tailnet_enabled               = var.tailnet != null
  web_port                      = 41300
  control_plane_tasks_role_name = "${var.name}-control-plane-tasks"
  control_plane_tasks_role_arn  = "arn:aws:iam::${local.aws_account_id}:role/${local.control_plane_tasks_role_name}"

  # Read through the listener, so the web service registers only once the target group has a load balancer.
  web_tailnet_load_balancer = !local.tailnet_enabled ? {} : {
    nlb-http = {
      target_group_arn = module.internal_nlb.listeners["web"].arn == null ? null : module.internal_nlb.target_groups["web"].arn
      container_name   = "web"
      container_port   = local.web_port
    }
  }

  slack_enabled  = var.slack != null && try(var.slack.enabled, true)
  github_enabled = var.github != null && try(var.github.enabled, true)
  github_kms_key = try(var.github.kms_key_arn, null)
  github_kms_statements = [for s in [
    {
      actions   = ["kms:Sign"]
      resources = [local.github_kms_key]
      condition = [{
        test     = "StringEquals"
        variable = "kms:SigningAlgorithm"
        values   = ["RSASSA_PKCS1_V1_5_SHA_256"]
      }]
    },
  ] : s if local.github_kms_key != null && local.github_enabled]

  private_subnet_cidrs = join(",", sort([for s in data.aws_subnet.private : s.cidr_block]))

  control_plane_environment = concat(
    [
      { name = "PM_HTTP_PORT", value = "8080" },
      { name = "PM_GRPC_PORT", value = "9090" },
      { name = "PM_DB_URL", value = "jdbc:postgresql://${module.aurora.cluster_endpoint}:${module.aurora.cluster_port}/proxymonster" },
      { name = "PM_DB_USER", value = local.db_master_username },
      { name = "PM_MCP_RESOURCE", value = "https://${var.console_hostname}/mcp" },
      # The console ALB is the edge whose X-Forwarded-* may be believed, and it sits in
      # var.private_subnets (alb.tf), so its ENIs must be in this set. Unset, every audit row
      # records the load balancer as the requester_ip instead of the client, and any policy
      # conditioning on it fails closed.
      #
      # This trusts the private subnets, which is WIDER than the ALB: the web and proxy tasks
      # share them, so a compromised in-VPC task could forge X-Forwarded-For and misattribute
      # an audit row. An ENI-only trust set is not expressible here (the addresses are dynamic
      # and would churn every deployment), so this is a deliberate trade: narrower than the
      # VPC, wider than the edge. Tightening it needs the app to accept a resolvable name or
      # the ALB to get static ENIs.
      { name = "PM_TRUSTED_PROXIES", value = local.private_subnet_cidrs },
    ],
    var.instance.name == null ? [] : [{ name = "PM_INSTANCE_NAME", value = var.instance.name }],
    var.instance.description == "" ? [] : [{ name = "PM_INSTANCE_DESCRIPTION", value = var.instance.description }],
    var.oidc == null ? [
      # No IdP yet: run auth-disabled. PM_AUTH_DEBUG alone trips the app's
      # "production-looking" guard (PM_SESSION_SECRET is set), so PM_DEV opts in.
      { name = "PM_AUTH_DEBUG", value = "true" },
      { name = "PM_DEV", value = "true" },
      ] : [
      { name = "PM_AUTH_DEBUG", value = "false" },
      { name = "PM_OIDC_ISSUER", value = var.oidc.issuer },
      { name = "PM_OIDC_CLIENT_ID", value = var.oidc.client_id },
      { name = "PM_OIDC_REDIRECT_URI", value = "https://${var.console_hostname}/auth/oidc/callback" },
      # Required for SSO to grant anything: see the group_map note on var.oidc. Passthrough
      # (this unset) filters `system:*`, so an admin signs in and resolves to zero roles.
      { name = "PM_OIDC_GROUP_MAP", value = var.oidc.group_map },
    ],
    try(var.oidc.user_attributes, "") == "" ? [] : [
      { name = "PM_OIDC_USER_ATTRIBUTES", value = var.oidc.user_attributes },
    ],
    !local.slack_enabled ? [] : concat(
      [
        { name = "PM_NOTIFY_STATEMENT", value = var.slack.statement },
        { name = "PM_NOTIFY_LOCALE", value = var.slack.locale },
      ],
      length(var.slack.channels) == 0 ? [] : [
        { name = "PM_SLACK_CHANNELS", value = join(",", [for r in var.slack.channels : "${r.tag}=${r.channel}"]) },
      ],
      var.slack.mode == null ? [] : [{ name = "PM_SLACK_MODE", value = var.slack.mode }],
    ),
    !local.github_enabled ? [] : concat(
      [{ name = "PM_GITHUB_APP_ID", value = var.github.app_id }],
      var.github.identity == "" ? [] : [{ name = "PM_GITHUB_IDENTITY", value = var.github.identity }],
      local.github_kms_key == null ? [] : [{ name = "PM_GITHUB_APP_KMS_KEY_ID", value = local.github_kms_key }],
    ),
    length(var.ci_oidc_issuers) == 0 ? [] : [
      { name = "PM_CI_OIDC_ISSUERS", value = join(",", [for name, issuer in var.ci_oidc_issuers : "${name}=${issuer}"]) },
    ],
    !local.tailnet_enabled ? [] : [
      { name = "AWS_REGION", value = local.aws_region },
      { name = "PM_TAILNET_CLIENT_ID", value = var.tailnet.client_id },
      { name = "PM_TAILNET_AUDIENCE", value = local.tailscale_audience },
      { name = "PM_TAILNET_TAGS", value = var.tailnet.tag },
      { name = "PM_TAILNET_SERVICE", value = var.tailnet.service_name },
      { name = "PM_TAILNET_CERT_ARN", value = one(data.aws_acm_certificate.tailnet[*].arn) },
      { name = "PM_WEB_URL", value = "http://${module.internal_nlb.dns_name}:${local.web_port}" },
    ],
  )

  control_plane_secrets = concat(
    [
      { name = "PM_DB_PASSWORD", valueFrom = aws_secretsmanager_secret.db_master.arn },
      { name = "PM_SESSION_SECRET", valueFrom = aws_secretsmanager_secret.session_secret.arn },
      { name = "PM_RESULT_KEY", valueFrom = aws_secretsmanager_secret.result_key.arn },
      { name = "PM_SECRET_TOKEN", valueFrom = aws_secretsmanager_secret.grpc_token.arn },
    ],
    var.oidc == null ? [] : [
      { name = "PM_OIDC_CLIENT_SECRET", valueFrom = aws_secretsmanager_secret.oidc_client_secret.arn },
    ],
    !local.slack_enabled ? [] : [
      { name = "PM_SLACK_BOT_TOKEN", valueFrom = "${one(values(aws_secretsmanager_secret.slack)[*].arn)}:bot_token::" },
      { name = "PM_SLACK_APP_TOKEN", valueFrom = "${one(values(aws_secretsmanager_secret.slack)[*].arn)}:app_token::" },
    ],
    !local.github_enabled || local.github_kms_key != null ? [] : [
      { name = "PM_GITHUB_APP_PRIVATE_KEY", valueFrom = one(values(aws_secretsmanager_secret.github_app_key)[*].arn) },
    ],
  )

  control_plane_secret_arns = concat(
    [
      aws_secretsmanager_secret.session_secret.arn,
      aws_secretsmanager_secret.result_key.arn,
      aws_secretsmanager_secret.grpc_token.arn,
      aws_secretsmanager_secret.db_master.arn,
    ],
    var.oidc == null ? [] : [aws_secretsmanager_secret.oidc_client_secret.arn],
    !local.slack_enabled ? [] : [one(values(aws_secretsmanager_secret.slack)[*].arn)],
    !local.github_enabled || local.github_kms_key != null ? [] : [one(values(aws_secretsmanager_secret.github_app_key)[*].arn)],
  )

  auditmon_slack_enabled = var.auditmon_slack_alerts != null && try(var.auditmon_slack_alerts.enabled, true)

  # auditmon runs env-only on a missing config file, so a split between config-init's write path and
  # the monitor's read path (AUDITMON_CONFIG) would silently drop the rules and sink instead of failing.
  auditmon_config_path = "/etc/auditmon/auditmon.yaml"

  # The rules run on every stack — audit checks are independent of Slack — so they are always mounted;
  # the alerts sink is added only where a caller opts into Slack (var.auditmon_slack_alerts).
  auditmon_config_yaml = yamlencode(merge(
    {
      rules = {
        mass_export = {
          window                    = "10m"
          heuristic_max_broad_reads = 20
          default                   = { rows = 10000, bytes = 104857600 }
        }
        bulk_pii = {
          window                   = "5m"
          max_pii_decisions        = 50
          max_distinct_pii_columns = 10
        }
        off_hours = {
          business_hours = "08:00-20:00 Asia/Seoul"
          applies_to     = ["pii_read", "write"]
        }
        repeated_deny = {
          window   = "5m"
          max_deny = 5
        }
      }
    },
    local.auditmon_slack_enabled ? {
      alerts = {
        dedup_window = "15m"
        console_url  = "https://${var.console_hostname}"
        sinks = [{
          type         = "webhook"
          format       = "slack"
          url_env      = "SLACK_WEBHOOK_URL"
          min_severity = try(var.auditmon_slack_alerts.min_severity, "warn")
          rules        = ["*"]
        }]
      }
    } : {},
  ))
}

locals {
  tailscale_service           = "${var.name}-tailscale"
  tailscale_audience          = "tailscale.workload.identity"
  tailscale_tasks_role_name   = "${var.name}-tailscale-tasks"
  tailscale_tasks_role_arn    = "arn:aws:iam::${local.aws_account_id}:role/${local.tailscale_tasks_role_name}"
  tailscale_serve_config_path = "/data/ts/serve.json"
  tailscale_serve_config = var.tailscale == null ? "" : local.edge_enabled ? jsonencode({
    Services = {
      (var.tailscale.service_name) = {
        TCP = merge(
          {
            "80"  = { TCPForward = "127.0.0.1:${local.edge_http_port}", ProxyProtocol = 2 }
            "443" = { TCPForward = "127.0.0.1:${local.edge_https_port}", ProxyProtocol = 2 }
          },
          { for key, port in local.edge_wire_ports : tostring(port) => { TCPForward = "${module.edge_nlb[0].dns_name}:${port}", ProxyProtocol = 2 } },
        )
      }
    }
    }) : jsonencode({
    Services = {
      (var.tailscale.service_name) = {
        TCP = {
          "80"  = { TCPForward = "${module.console_alb.dns_name}:80" }
          "443" = { TCPForward = "${module.console_alb.dns_name}:443" }
        }
      }
    }
  })
}

module "ecs" {
  source  = "terraform-aws-modules/ecs/aws"
  version = "~> 7.5"

  cluster_name = var.name

  cluster_setting = [
    {
      name  = "containerInsights"
      value = "enabled"
    }
  ]

  cluster_capacity_providers = ["FARGATE"]
  default_capacity_provider_strategy = {
    FARGATE = {
      weight = 100
      base   = 1
    }
  }

  services = merge(
    {
      control-plane = {
        cpu    = var.control_plane_task_size.cpu
        memory = var.control_plane_task_size.memory

        container_definitions = {
          control-plane = {
            essential = true
            # Explicit so the drain budget is reviewable, not an upstream module default. Covers the
            # control-plane's bounded shutdown (a few seconds) before SIGKILL.
            stop_timeout = 30
            image        = var.images.control_plane

            portMappings = [
              {
                name          = "http"
                containerPort = 8080
                protocol      = "tcp"
              },
              {
                name          = "grpc"
                containerPort = 9090
                protocol      = "tcp"
              },
            ]

            environment = local.control_plane_environment
            secrets     = local.control_plane_secrets

            # Cedar extracts its native lib to the image's writable /tmp (1777) at boot;
            # the module's default read-only root fs blocks that. A mounted scratch volume
            # would shadow /tmp as root-owned 0755, so relax the root fs instead.
            readonlyRootFilesystem = false

            enable_cloudwatch_logging = true
          }
        }

        subnet_ids = var.private_subnets

        task_exec_secret_arns = local.control_plane_secret_arns

        # A fixed name, so policies outside this module that name the role's ARN survive a role replacement.
        tasks_iam_role_name            = local.control_plane_tasks_role_name
        tasks_iam_role_use_name_prefix = false
        # null, not []: the ECS module creates a task policy for any non-null list.
        tasks_iam_role_statements = !local.tailnet_enabled && length(local.github_kms_statements) == 0 ? null : concat([for s in [
          {
            actions   = ["sts:GetWebIdentityToken"]
            resources = ["*"]
            condition = [
              {
                test     = "ForAllValues:StringEquals"
                variable = "sts:IdentityTokenAudience"
                values   = [local.tailscale_audience]
              },
              {
                test     = "Null"
                variable = "sts:IdentityTokenAudience"
                values   = ["false"]
              },
              {
                test     = "NumericLessThanEquals"
                variable = "sts:DurationSeconds"
                values   = ["300"]
              },
            ]
          },
          {
            actions   = ["acm:ExportCertificate"]
            resources = [one(data.aws_acm_certificate.tailnet[*].arn)]
          },
        ] : s if local.tailnet_enabled], local.github_kms_statements)

        security_group_ingress_rules = merge(
          {
            alb-http = {
              from_port                    = 8080
              to_port                      = 8080
              ip_protocol                  = "tcp"
              referenced_security_group_id = module.console_alb.security_group_id
            }
            nlb-http = {
              from_port                    = 8080
              to_port                      = 8080
              ip_protocol                  = "tcp"
              referenced_security_group_id = module.internal_nlb.security_group_id
            }
            nlb-grpc = {
              from_port                    = 9090
              to_port                      = 9090
              ip_protocol                  = "tcp"
              referenced_security_group_id = module.internal_nlb.security_group_id
            }
          },
          { for key, value in {
            edge-http = {
              from_port                    = 8080
              to_port                      = 8080
              ip_protocol                  = "tcp"
              referenced_security_group_id = try(module.edge_nlb[0].security_group_id, null)
            }
          } : key => value if local.edge_enabled },
        )
        security_group_egress_rules = {
          all = {
            ip_protocol = "-1"
            cidr_ipv4   = "0.0.0.0/0"
            description = "Aurora, Secrets Manager, ECR, OIDC IdP"
          }
        }

        desired_count      = 1
        enable_autoscaling = false

        requires_compatibilities = ["FARGATE"]
        launch_type              = "FARGATE"
        runtime_platform = {
          cpu_architecture        = "ARM64"
          operating_system_family = "LINUX"
        }

        # Flyway migrates the store on first boot before /health responds.
        health_check_grace_period_seconds = 120

        load_balancer = merge(
          {
            alb-http = {
              target_group_arn = module.console_alb.target_groups["control-plane"].arn
              container_name   = "control-plane"
              container_port   = 8080
            }
            nlb-http = {
              target_group_arn = module.internal_nlb.target_groups["cp-http"].arn
              container_name   = "control-plane"
              container_port   = 8080
            }
            nlb-grpc = {
              target_group_arn = module.internal_nlb.target_groups["cp-grpc"].arn
              container_name   = "control-plane"
              container_port   = 9090
            }
          },
          { for key, value in {
            edge-http = {
              target_group_arn = try(local.edge_target_group_arns_after_listeners["cp-http"], null)
              container_name   = "control-plane"
              container_port   = 8080
            }
          } : key => value if local.edge_enabled },
        )
      }

      web = {
        cpu    = var.web_task_size.cpu
        memory = var.web_task_size.memory

        container_definitions = {
          web = {
            essential = true
            image     = var.images.web

            portMappings = [
              {
                name          = "http"
                containerPort = 41300
                protocol      = "tcp"
              },
            ]

            environment = [
              { name = "PM_CP_URL", value = "http://${module.internal_nlb.dns_name}:8080" },
            ]

            enable_cloudwatch_logging = true
          }
        }

        subnet_ids = var.private_subnets

        security_group_ingress_rules = merge(
          {
            alb-http = {
              from_port                    = 41300
              to_port                      = 41300
              ip_protocol                  = "tcp"
              referenced_security_group_id = module.console_alb.security_group_id
            }
          },
          { for key, value in {
            edge-http = {
              from_port                    = 41300
              to_port                      = 41300
              ip_protocol                  = "tcp"
              referenced_security_group_id = try(module.edge_nlb[0].security_group_id, null)
            }
          } : key => value if local.edge_enabled },
          { for key, value in {
            nlb-http = {
              from_port                    = local.web_port
              to_port                      = local.web_port
              ip_protocol                  = "tcp"
              referenced_security_group_id = module.internal_nlb.security_group_id
            }
          } : key => value if local.tailnet_enabled },
        )
        security_group_egress_rules = {
          all = {
            ip_protocol = "-1"
            cidr_ipv4   = "0.0.0.0/0"
            description = "Control plane via NLB, ECR"
          }
        }

        desired_count      = 1
        enable_autoscaling = false

        requires_compatibilities = ["FARGATE"]
        launch_type              = "FARGATE"
        runtime_platform = {
          cpu_architecture        = "ARM64"
          operating_system_family = "LINUX"
        }

        health_check_grace_period_seconds = 60

        load_balancer = merge(
          {
            alb-http = {
              target_group_arn = module.console_alb.target_groups["web"].arn
              container_name   = "web"
              container_port   = 41300
            }
          },
          { for key, value in {
            edge-http = {
              target_group_arn = try(local.edge_target_group_arns_after_listeners["web"], null)
              container_name   = "web"
              container_port   = 41300
            }
          } : key => value if local.edge_enabled },
          local.web_tailnet_load_balancer,
        )
      }
    },
    {
      for key, ds in local.serving_datasources : "proxy-${key}" => {
        cpu    = var.proxy_task_size.cpu
        memory = var.proxy_task_size.memory

        volume = {
          wire-tls = {}
        }

        container_definitions = {
          # The proxy reads its cert and key as FILES (it watches the paths to reload) while ECS injects
          # secrets as environment variables. This writes them onto a volume both containers share, then
          # exits; the proxy does not start until it has (dependsOn SUCCESS).
          tls-init = {
            essential  = false
            image      = "public.ecr.aws/docker/library/busybox:1.37"
            user       = "0"
            entrypoint = ["/bin/sh", "-c"]
            command = [join(" ", concat([
              "set -eu;",
              # The shell is created empty and filled by hand, so an unfilled secret is the expected
              # first state. Refuse it here: writing empty files instead makes the proxy fail to parse
              # a certificate, which reads as a code fault rather than an unfilled secret.
              "test -n \"$WIRE_TLS_CERT\" || { echo 'wire-tls secret carries no cert' >&2; exit 1; };",
              "test -n \"$WIRE_TLS_KEY\" || { echo 'wire-tls secret carries no key' >&2; exit 1; };",
              "printf %s \"$WIRE_TLS_CERT\" > /tls/tls.crt;",
              "printf %s \"$WIRE_TLS_KEY\"  > /tls/tls.key;",
              # The key is group-readable only, so proxy_runtime_gid must be the gid the proxy image
              # runs as. Nothing here can check that — this container does not have the proxy image —
              # and a mismatch surfaces as the proxy crashing on a permission-denied key read. The
              # variable exists so the coupling is declared rather than buried in a literal.
              "chmod 0644 /tls/tls.crt; chmod 0640 /tls/tls.key;",
              "chown 0:${var.proxy_runtime_gid} /tls/tls.key",
              ], ds.engine != "bigquery" ? [] : [
              ";",
              "printf %s ${base64encode(local.google_credential_configs[key])} | base64 -d > ${local.google_credentials_path};",
              "chmod 0644 ${local.google_credentials_path}",
            ]))]

            secrets = [
              { name = "WIRE_TLS_CERT", valueFrom = "${aws_secretsmanager_secret.wire_tls.arn}:cert::" },
              { name = "WIRE_TLS_KEY", valueFrom = "${aws_secretsmanager_secret.wire_tls.arn}:key::" },
            ]

            mountPoints = [{ sourceVolume = "wire-tls", containerPath = "/tls", readOnly = false }]

            enable_cloudwatch_logging = true
          }

          proxy = {
            essential = true
            # Explicit drain budget: comfortably covers goproxy's 10s bounded drain before SIGKILL.
            stop_timeout = 30
            image        = var.images.proxy

            dependsOn   = [{ containerName = "tls-init", condition = "SUCCESS" }]
            mountPoints = [{ sourceVolume = "wire-tls", containerPath = "/tls", readOnly = true }]

            portMappings = concat(
              [
                {
                  name          = "wire"
                  containerPort = ds.wire_port
                  protocol      = "tcp"
                },
              ],
              local.edge_wire_enabled ? [
                {
                  name          = "wire-relayed"
                  containerPort = local.wire_proxy_protocol_port
                  protocol      = "tcp"
                },
              ] : [],
            )

            environment = concat(
              [
                { name = "PM_ENGINE", value = ds.engine },
                { name = "PM_DATASOURCE_NAME", value = key },
                { name = "PM_PROXY_PORT", value = tostring(ds.wire_port) },
                # The address a client dials to reach this proxy, which the proxy cannot infer: its own
                # task IP is not reachable and changes on every deployment. Unset, the control plane has
                # no connect address for the datasource and pmon cannot broker it at all. The internal
                # NLB is that address — it has a listener per wire port and survives task replacement.
                { name = "PM_ADVERTISE_ADDR", value = "${module.internal_nlb.dns_name}:${ds.wire_port}" },
                { name = "PM_TLS_CERT", value = "/tls/tls.crt" },
                { name = "PM_TLS_KEY", value = "/tls/tls.key" },
                { name = "PM_CONTROL_PLANE_GRPC", value = "${module.internal_nlb.dns_name}:9090" },
                { name = "PM_MCP_RESOURCE", value = "https://${var.console_hostname}/mcp" },
              ],
              ds.engine == "athena" ? [
                { name = "AWS_REGION", value = local.aws_region },
                { name = "PM_TARGET_DB", value = ds.athena.database },
                { name = "PM_ATHENA_WORKGROUP", value = ds.athena.workgroup },
                { name = "PM_ATHENA_DEFAULT_CATALOG", value = ds.athena.catalog },
                ] : ds.engine == "bigquery" ? [
                { name = "AWS_REGION", value = local.aws_region },
                { name = "PM_TARGET_DB", value = ds.bigquery.dataset },
                { name = "PM_BIGQUERY_PROJECT", value = ds.bigquery.project },
                { name = "PM_BIGQUERY_LOCATION", value = ds.bigquery.location },
                { name = "GOOGLE_APPLICATION_CREDENTIALS", value = local.google_credentials_path },
                ] : [
                { name = "PM_TARGET_HOST", value = ds.target.host },
                { name = "PM_TARGET_PORT", value = tostring(ds.target.port) },
                { name = "PM_TARGET_DB", value = ds.target.db },
              ],
              ds.target == null ? [] : ds.target.tls == "disable" ? [] : [{ name = "PM_TARGET_TLS", value = ds.target.tls }],
              try(ds.target.ca, null) == null ? [] : [{ name = "PM_TARGET_CA", value = ds.target.ca }],
              ds.tags == "" ? [] : [{ name = "PM_DATASOURCE_TAGS", value = ds.tags }],
              ds.description == "" ? [] : [{ name = "PM_DATASOURCE_DESCRIPTION", value = ds.description }],
              local.edge_wire_enabled ? [
                { name = "PM_PROXY_PROTOCOL_PORT", value = tostring(local.wire_proxy_protocol_port) },
                { name = "PM_TRUSTED_PROXIES", value = local.edge_nlb_addresses },
              ] : [],
            )

            secrets = concat(
              [{ name = "PM_SECRET_TOKEN", valueFrom = aws_secretsmanager_secret.grpc_token.arn }],
              ds.target == null ? [] : [
                { name = "PM_TARGET_USER", valueFrom = "${aws_secretsmanager_secret.target_credentials[key].arn}:username::" },
                { name = "PM_TARGET_PASSWORD", valueFrom = "${aws_secretsmanager_secret.target_credentials[key].arn}:password::" },
              ],
            )

            enable_cloudwatch_logging = true
          }
        }

        subnet_ids = var.private_subnets

        task_exec_secret_arns = concat(
          [
            aws_secretsmanager_secret.grpc_token.arn,
            aws_secretsmanager_secret.wire_tls.arn,
          ],
          ds.target == null ? [] : [aws_secretsmanager_secret.target_credentials[key].arn],
        )

        # The Athena proxy is itself the Athena client: it queries as this task role, scoped to the
        # workgroup, the S3 prefixes, and this account's Glue catalog.
        tasks_iam_role_statements = ds.engine != "athena" ? null : concat([
          {
            actions = [
              "athena:GetWorkGroup",
              "athena:StartQueryExecution",
              "athena:GetQueryExecution",
              "athena:GetQueryResults",
              "athena:StopQueryExecution",
              "athena:GetPreparedStatement",
            ]
            resources = ["arn:aws:athena:${local.aws_region}:${local.aws_account_id}:workgroup/${ds.athena.workgroup}"]
          },
          {
            actions   = ["athena:GetDataCatalog", "athena:ListDatabases", "athena:GetDatabase", "athena:ListTableMetadata", "athena:GetTableMetadata"]
            resources = ["arn:aws:athena:${local.aws_region}:${local.aws_account_id}:datacatalog/${ds.athena.catalog}"]
          },
          {
            # Enumerations with no resource type: IAM accepts them only on "*".
            actions   = ["athena:ListDataCatalogs", "athena:ListWorkGroups"]
            resources = ["*"]
          },
          {
            actions = [
              "glue:BatchGetPartition",
              "glue:GetDatabase",
              "glue:GetDatabases",
              "glue:GetPartition",
              "glue:GetPartitions",
              "glue:GetTable",
              "glue:GetTables",
            ]
            resources = [
              "arn:aws:glue:${local.aws_region}:${local.aws_account_id}:catalog",
              "arn:aws:glue:${local.aws_region}:${local.aws_account_id}:database/*",
              "arn:aws:glue:${local.aws_region}:${local.aws_account_id}:table/*/*",
            ]
          },
          {
            actions   = ["s3:GetBucketLocation"]
            resources = distinct([for prefix in concat([ds.athena.result_prefix], ds.athena.data_prefixes) : "arn:aws:s3:::${split("/", prefix)[0]}"])
          },
          ],
          # ListBucket is bucket-scoped, so the key prefixes are the condition; one statement per bucket
          # keeps one bucket's prefixes from applying to another.
          [for bucket in distinct([for prefix in concat([ds.athena.result_prefix], ds.athena.data_prefixes) : split("/", prefix)[0]]) : {
            actions   = ["s3:ListBucket"]
            resources = ["arn:aws:s3:::${bucket}"]
            condition = [{
              test     = "StringLike"
              variable = "s3:prefix"
              values = [
                for prefix in concat([ds.athena.result_prefix], ds.athena.data_prefixes) :
                "${join("/", slice(split("/", prefix), 1, length(split("/", prefix))))}*" if split("/", prefix)[0] == bucket
              ]
            }]
          }],
          [
            {
              actions   = ["s3:GetObject"]
              resources = [for prefix in ds.athena.data_prefixes : "arn:aws:s3:::${prefix}*"]
            },
            {
              actions   = ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"]
              resources = ["arn:aws:s3:::${ds.athena.result_prefix}*"]
            },
          ],
          local.athena_glue_guard_statements[key],
        )

        # Deterministic name so policies can carry it as a literal ARN; a reference would cycle.
        task_exec_iam_role_use_name_prefix = false
        task_exec_iam_role_name            = "proxy-${key}-task-exec"

        tasks_iam_role_use_name_prefix = ds.engine != "bigquery"
        tasks_iam_role_name            = ds.engine == "bigquery" ? local.bigquery_task_role_names[key] : null

        security_group_ids = ds.extra_security_group_ids

        security_group_ingress_rules = merge(
          {
            nlb-wire = {
              from_port                    = ds.wire_port
              to_port                      = ds.wire_port
              ip_protocol                  = "tcp"
              referenced_security_group_id = module.internal_nlb.security_group_id
            }
          },
          { for rule, value in {
            edge-wire = {
              from_port                    = local.wire_proxy_protocol_port
              to_port                      = local.wire_proxy_protocol_port
              ip_protocol                  = "tcp"
              referenced_security_group_id = try(module.edge_nlb[0].security_group_id, null)
            }
            edge-wire-health = {
              from_port                    = ds.wire_port
              to_port                      = ds.wire_port
              ip_protocol                  = "tcp"
              referenced_security_group_id = try(module.edge_nlb[0].security_group_id, null)
            }
          } : rule => value if local.edge_wire_enabled },
        )
        security_group_egress_rules = {
          all = {
            ip_protocol = "-1"
            cidr_ipv4   = "0.0.0.0/0"
            description = "Backend DB, control-plane gRPC via NLB, ECR"
          }
        }

        desired_count      = 1
        enable_autoscaling = false

        requires_compatibilities = ["FARGATE"]
        launch_type              = "FARGATE"
        runtime_platform = {
          cpu_architecture        = "ARM64"
          operating_system_family = "LINUX"
        }

        load_balancer = merge(
          {
            nlb-wire = {
              target_group_arn = module.internal_nlb.target_groups["wire/${key}"].arn
              container_name   = "proxy"
              container_port   = ds.wire_port
            }
          },
          { for name, value in {
            edge-wire = {
              target_group_arn = try(local.edge_target_group_arns_after_listeners["wire/${key}"], null)
              container_name   = "proxy"
              container_port   = local.wire_proxy_protocol_port
            }
          } : name => value if local.edge_wire_enabled },
        )
      }
    },
    {
      # The audit-trail monitor: it verifies the hash chain, signs anchors off-box into the
      # WORM bucket, and raises anomaly alerts. It serves no traffic, so it has no load
      # balancer, no ingress, and no port — a single task that polls the store on a timer.
      #
      # An audit trail that nothing verifies is a log. Deploying this is what makes the chain
      # tamper-EVIDENT rather than merely tamper-resistant: the signed anchors it writes are
      # the off-box witness a later re-anchor cannot forge, which is exactly why the bucket
      # is Object-Lock and the signing key is asymmetric and KMS-held.
      auditmon = {
        cpu    = var.auditmon_task_size.cpu
        memory = var.auditmon_task_size.memory

        volume = { auditmon-config = {} }

        container_definitions = {
          auditmon = {
            essential = true
            image     = var.images.auditmon

            environment = [
              { name = "AUDITMON_MONITOR_BUCKET", value = module.audit_bucket.s3_bucket_id },
              { name = "AUDITMON_MONITOR_KMS_KEY_ID", value = module.audit_signer_key.key_arn },
              { name = "AUDITMON_MONITOR_SIGNER_TYPE", value = "kms" },
              { name = "AUDITMON_MONITOR_SIGNER_KEY_ID", value = module.audit_signer_key.key_id },
              { name = "AUDITMON_CONFIG", value = local.auditmon_config_path },
              # The same store the control plane uses, passed as parts rather than a composed DSN, so
              # there is no second spelling of one credential to keep in step. Only the password is a
              # secret (below); the rest are ordinary configuration.
              { name = "AUDITMON_DB_HOST", value = module.aurora.cluster_endpoint },
              { name = "AUDITMON_DB_PORT", value = tostring(module.aurora.cluster_port) },
              { name = "AUDITMON_DB_NAME", value = "proxymonster" },
              { name = "AUDITMON_DB_USER", value = local.db_master_username },
            ]

            secrets = concat(
              [{ name = "AUDITMON_DB_PASSWORD", valueFrom = aws_secretsmanager_secret.db_master.arn }],
              local.auditmon_slack_enabled ? [
                { name = "SLACK_WEBHOOK_URL", valueFrom = one(aws_secretsmanager_secret.alert_slack_webhook[*].arn) },
              ] : [],
            )

            # Read the config only after config-init has written it (it writes once and exits 0).
            dependsOn   = [{ containerName = "config-init", condition = "SUCCESS" }]
            mountPoints = [{ sourceVolume = "auditmon-config", containerPath = dirname(local.auditmon_config_path), readOnly = true }]

            enable_cloudwatch_logging = true
          }

          # No configmap on Fargate: like the wire proxy's tls-init, a throwaway container writes the
          # rendered config (always the rules; plus the Slack sink where enabled) to the shared volume.
          config-init = {
            essential  = false
            image      = "public.ecr.aws/docker/library/busybox:1.37"
            user       = "0"
            entrypoint = ["/bin/sh", "-c"]
            command = [join(" ", [
              "set -eu;",
              "printf %s \"$AUDITMON_CONFIG_YAML\" > ${local.auditmon_config_path}",
            ])]

            environment = [
              { name = "AUDITMON_CONFIG_YAML", value = local.auditmon_config_yaml },
            ]

            mountPoints = [{ sourceVolume = "auditmon-config", containerPath = dirname(local.auditmon_config_path), readOnly = false }]

            enable_cloudwatch_logging = true
          }
        }

        subnet_ids = var.private_subnets

        task_exec_secret_arns = concat(
          [aws_secretsmanager_secret.db_master.arn],
          local.auditmon_slack_enabled ? [one(aws_secretsmanager_secret.alert_slack_webhook[*].arn)] : [],
        )

        # Read the trail, write anchors, sign them, and verify them on read-back. Nothing here
        # can delete or overwrite an anchor: no DeleteObject, and the bucket's Object-Lock
        # retention would refuse it anyway.
        tasks_iam_role_statements = [
          {
            actions   = ["s3:PutObject", "s3:GetObject", "s3:ListBucket"]
            resources = [module.audit_bucket.s3_bucket_arn, "${module.audit_bucket.s3_bucket_arn}/*"]
          },
          {
            actions   = ["kms:Sign", "kms:Verify"]
            resources = [module.audit_signer_key.key_arn]
          },
        ]

        security_group_egress_rules = {
          all = {
            ip_protocol = "-1"
            cidr_ipv4   = "0.0.0.0/0"
            description = "Aurora, S3, KMS, Secrets Manager, CloudWatch Logs, ECR"
          }
        }

        desired_count      = 1
        enable_autoscaling = false

        requires_compatibilities = ["FARGATE"]
        launch_type              = "FARGATE"
        runtime_platform = {
          cpu_architecture        = "ARM64"
          operating_system_family = "LINUX"
        }
      }
    },
    var.tailscale == null ? {} : {
      (local.tailscale_service) = {
        cpu    = local.edge_task_size.cpu
        memory = local.edge_task_size.memory

        volume = merge({ tailscale-config = {} }, { for key, value in { edge-certs = {} } : key => value if local.edge_enabled })

        container_definitions = merge({
          tailscale = {
            essential = true
            image     = var.tailscale.image

            environment = [
              { name = "TS_HOSTNAME", value = local.tailscale_service },
              { name = "TS_USERSPACE", value = "true" },
              { name = "TS_CLIENT_ID", value = var.tailscale.client_id },
              { name = "TS_AUDIENCE", value = local.tailscale_audience },
              { name = "TS_EXTRA_ARGS", value = "--advertise-tags=${var.tailscale.tag}" },
              { name = "TS_ACCEPT_DNS", value = "false" },
              { name = "TS_TAILSCALED_EXTRA_ARGS", value = "--port=41641" },
              { name = "TS_ENABLE_HEALTH_CHECK", value = "true" },
              { name = "TS_LOCAL_ADDR_PORT", value = "0.0.0.0:8080" },
              { name = "TS_SERVE_CONFIG", value = local.tailscale_serve_config_path },
              { name = "AWS_REGION", value = local.aws_region },
            ]

            readonlyRootFilesystem = false

            dependsOn = concat(
              [{ containerName = "config-init", condition = "SUCCESS" }],
              local.edge_enabled ? [{ containerName = "caddy", condition = "HEALTHY" }] : [],
            )
            mountPoints = [{ sourceVolume = "tailscale-config", containerPath = dirname(local.tailscale_serve_config_path), readOnly = true }]

            healthCheck = {
              command     = ["CMD-SHELL", "wget -q --spider http://127.0.0.1:8080/healthz || exit 1"]
              interval    = 30
              timeout     = 5
              retries     = 3
              startPeriod = 30
            }

            linuxParameters = {
              initProcessEnabled = true
            }

            enable_cloudwatch_logging = true
          }

          config-init = {
            essential  = false
            image      = "public.ecr.aws/docker/library/busybox:1.37"
            user       = "0"
            entrypoint = ["/bin/sh", "-c"]
            command = [join(" ", concat(
              [
                "set -eu;",
                "printf %s \"$TS_SERVE_CONFIG_JSON\" > ${local.tailscale_serve_config_path}",
              ],
              local.edge_enabled ? [
                "; printf %s \"$EDGE_CADDYFILE\" > ${local.edge_caddyfile_path}",
              ] : [],
            ))]

            environment = concat(
              [
                { name = "TS_SERVE_CONFIG_JSON", value = local.tailscale_serve_config },
              ],
              local.edge_enabled ? [
                { name = "EDGE_CADDYFILE", value = local.edge_caddyfile },
              ] : [],
            )

            mountPoints = [{ sourceVolume = "tailscale-config", containerPath = dirname(local.tailscale_serve_config_path), readOnly = false }]

            enable_cloudwatch_logging = true
          }
          }, { for key, value in {
            cert-export = {
              essential              = false
              image                  = try(local.tailscale_edge.cli_image, null)
              user                   = "0"
              entrypoint             = ["/bin/sh", "-c"]
              readonlyRootFilesystem = false
              command = [join(" ", [
                "set -eu; umask 077;",
                "od -An -N32 -tx1 /dev/urandom | tr -d ' \\n' > ${local.edge_cert_dir}/passphrase;",
                "aws acm export-certificate --certificate-arn \"$EDGE_CERTIFICATE_ARN\" --passphrase fileb://${local.edge_cert_dir}/passphrase --output json > /tmp/export.json;",
                "jq -r '.Certificate, .CertificateChain' /tmp/export.json > ${local.edge_cert_dir}/cert.pem;",
                "jq -r '.PrivateKey' /tmp/export.json > ${local.edge_cert_dir}/key.enc;",
                "rm -f /tmp/export.json",
              ])]

              environment = [
                { name = "AWS_REGION", value = local.aws_region },
                { name = "EDGE_CERTIFICATE_ARN", value = try(local.tailscale_edge.certificate_arn, null) },
              ]

              mountPoints = [{ sourceVolume = "edge-certs", containerPath = local.edge_cert_dir, readOnly = false }]

              enable_cloudwatch_logging = true
            }

            cert-decrypt = {
              essential              = false
              image                  = try(local.tailscale_edge.openssl_image, null)
              user                   = "0"
              entrypoint             = ["/bin/sh", "-c"]
              readonlyRootFilesystem = false
              command = [join(" ", [
                "set -eu; umask 077;",
                "openssl pkey -in ${local.edge_cert_dir}/key.enc -passin file:${local.edge_cert_dir}/passphrase -out ${local.edge_cert_dir}/key.pem;",
                "rm -f ${local.edge_cert_dir}/key.enc ${local.edge_cert_dir}/passphrase;",
                "chown ${local.edge_caddy_user} ${local.edge_cert_dir}/cert.pem ${local.edge_cert_dir}/key.pem",
              ])]

              dependsOn   = [{ containerName = "cert-export", condition = "SUCCESS" }]
              mountPoints = [{ sourceVolume = "edge-certs", containerPath = local.edge_cert_dir, readOnly = false }]

              enable_cloudwatch_logging = true
            }

            caddy = {
              essential              = true
              image                  = try(local.tailscale_edge.caddy_image, null)
              user                   = local.edge_caddy_user
              command                = ["caddy", "run", "--config", local.edge_caddyfile_path, "--adapter", "caddyfile"]
              readonlyRootFilesystem = false

              environment = [
                { name = "XDG_CONFIG_HOME", value = "/tmp/caddy/config" },
                { name = "XDG_DATA_HOME", value = "/tmp/caddy/data" },
              ]

              dependsOn = [
                { containerName = "config-init", condition = "SUCCESS" },
                { containerName = "cert-decrypt", condition = "SUCCESS" },
              ]
              mountPoints = [
                { sourceVolume = "tailscale-config", containerPath = dirname(local.tailscale_serve_config_path), readOnly = true },
                { sourceVolume = "edge-certs", containerPath = local.edge_cert_dir, readOnly = true },
              ]

              healthCheck = {
                command     = ["CMD-SHELL", "wget -q --spider http://127.0.0.1:${local.edge_health}/healthz || exit 1"]
                interval    = 30
                timeout     = 5
                retries     = 3
                startPeriod = 15
              }

              enable_cloudwatch_logging = true
            }
        } : key => value if local.edge_enabled })

        subnet_ids = var.private_subnets

        tasks_iam_role_name            = local.tailscale_tasks_role_name
        tasks_iam_role_use_name_prefix = false
        tasks_iam_role_statements = concat(
          [
            {
              actions   = ["sts:GetWebIdentityToken"]
              resources = ["*"]
              condition = [
                {
                  test     = "ForAllValues:StringEquals"
                  variable = "sts:IdentityTokenAudience"
                  values   = [local.tailscale_audience]
                },
                {
                  test     = "Null"
                  variable = "sts:IdentityTokenAudience"
                  values   = ["false"]
                },
                {
                  test     = "NumericLessThanEquals"
                  variable = "sts:DurationSeconds"
                  values   = ["300"]
                },
              ]
            },
          ],
          local.edge_enabled ? [
            {
              actions   = ["acm:ExportCertificate"]
              resources = [try(local.tailscale_edge.certificate_arn, null)]
            },
          ] : [],
        )

        security_group_ingress_rules = {
          wireguard = {
            from_port   = 41641
            to_port     = 41641
            ip_protocol = "udp"
            cidr_ipv4   = var.vpc_cidr
            description = "Tailscale WireGuard"
          }
        }
        security_group_egress_rules = {
          all = {
            ip_protocol = "-1"
            cidr_ipv4   = "0.0.0.0/0"
            description = "Tailscale control plane and DERP, console ALB, ECR, CloudWatch Logs"
          }
        }

        desired_count      = 1
        enable_autoscaling = false

        requires_compatibilities = ["FARGATE"]
        launch_type              = "FARGATE"
        runtime_platform = {
          cpu_architecture        = "ARM64"
          operating_system_family = "LINUX"
        }
      }
    },
  )
}

data "aws_iam_policy_document" "athena_glue_deny" {
  for_each = local.athena_glue_deny_policies

  statement {
    effect    = "Deny"
    actions   = ["glue:*"]
    resources = each.value.resources
  }
}

resource "aws_iam_policy" "athena_glue_deny" {
  for_each = local.athena_glue_deny_policies

  name_prefix = "${var.name}-${each.value.service}-glue-deny-"
  description = "Glue resources the ${each.value.service} task role may not use"
  policy      = data.aws_iam_policy_document.athena_glue_deny[each.key].json
}

resource "aws_iam_role_policy_attachment" "athena_glue_deny" {
  for_each = local.athena_glue_deny_policies

  role       = module.ecs.services[each.value.service].tasks_iam_role_name
  policy_arn = aws_iam_policy.athena_glue_deny[each.key].arn
}
