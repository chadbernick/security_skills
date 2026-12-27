# Cookbook index

One cookbook per technology, from upstream (see UPSTREAM.md). Every cookbook has the same steps: Detect, Check, Fix, Verify, Quiet failures, and an `As of` date. `scan.py` and `signals.tsv` route to these by technology name (`cookbook/<technology>.md`).

| Technology | Cookbook | Bucket |
| --- | --- | --- |
| OpenSSH, SSH servers, Git over SSH | [openssh](openssh.md) | key-exchange |
| OpenSSL, base images, endpoint checks | [openssl](openssl.md) | key-exchange |
| curl, libcurl, Git over HTTPS | [curl-git-https](curl-git-https.md) | key-exchange |
| GitHub: SSH, HTTPS hosts, Actions runners, GHES, OIDC | [github](github.md) | key-exchange |
| GitLab: gitlab.com, runners, self-managed, Pages | [gitlab](gitlab.md) | key-exchange |
| Bitbucket: Cloud, Pipelines images, Data Center | [bitbucket](bitbucket.md) | key-exchange |
| CircleCI: cloud hosts, executor images, runners, checkout, OIDC | [circleci](circleci.md) | key-exchange |
| Buildkite: API and agent hosts, the agent, hosted agents, OIDC, signed pipelines | [buildkite](buildkite.md) | key-exchange |
| OS defaults: macOS system tools, RHEL crypto-policies, Windows Schannel, .NET, Firefox policy | [os-defaults](os-defaults.md) | key-exchange |
| Anthropic API | [anthropic-api](anthropic-api.md) | key-exchange |
| OpenAI API | [openai-api](openai-api.md) | key-exchange |
| Gemini API: Google AI Studio and Vertex AI endpoints | [gemini-api](gemini-api.md) | key-exchange |
| Azure OpenAI and Azure AI Foundry | [azure-openai](azure-openai.md) | key-exchange |
| Amazon Bedrock | [aws-bedrock](aws-bedrock.md) | key-exchange |
| OpenRouter | [openrouter](openrouter.md) | key-exchange |
| Mistral API | [mistral-api](mistral-api.md) | key-exchange |
| Groq | [groq](groq.md) | key-exchange |
| Together AI | [together-ai](together-ai.md) | key-exchange |
| Fireworks AI | [fireworks-ai](fireworks-ai.md) | key-exchange |
| xAI API | [xai-api](xai-api.md) | key-exchange |
| DeepSeek API | [deepseek-api](deepseek-api.md) | key-exchange |
| DeepInfra | [deepinfra](deepinfra.md) | key-exchange |
| Moonshot AI (Kimi API) | [moonshot](moonshot.md) | key-exchange |
| Z.ai (GLM) and Zhipu BigModel | [z-ai](z-ai.md) | key-exchange |
| Alibaba Cloud Model Studio (DashScope, Qwen API) | [dashscope](dashscope.md) | key-exchange |
| SambaNova Cloud | [sambanova](sambanova.md) | key-exchange |
| NVIDIA NIM: API catalog and self-hosted containers | [nvidia-nim](nvidia-nim.md) | key-exchange |
| Novita AI | [novita](novita.md) | key-exchange |
| GitHub Copilot, Copilot CLI and GitHub Models | [github-copilot](github-copilot.md) | key-exchange |
| Claude Code | [claude-code](claude-code.md) | key-exchange |
| Codex CLI | [codex-cli](codex-cli.md) | key-exchange |
| Gemini CLI | [gemini-cli](gemini-cli.md) | key-exchange |
| Cursor (now Grok Build) | [cursor](cursor.md) | key-exchange |
| pi coding agent | [pi](pi.md) | key-exchange |
| MCP: Model Context Protocol servers | [mcp](mcp.md) | key-exchange |
| Ollama | [ollama](ollama.md) | key-exchange |
| LM Studio | [lm-studio](lm-studio.md) | key-exchange |
| llama.cpp server | [llama-cpp](llama-cpp.md) | key-exchange |
| vLLM | [vllm](vllm.md) | key-exchange |
| Hugging Face Hub: model downloads, tokens and model signing | [huggingface](huggingface.md) | key-exchange |
| LangSmith | [langsmith](langsmith.md) | key-exchange |
| Langfuse | [langfuse](langfuse.md) | key-exchange |
| Helicone | [helicone](helicone.md) | key-exchange |
| Braintrust | [braintrust](braintrust.md) | key-exchange |
| Pinecone | [pinecone](pinecone.md) | key-exchange |
| Qdrant and Qdrant Cloud | [qdrant](qdrant.md) | key-exchange |
| Chroma and Chroma Cloud | [chroma](chroma.md) | key-exchange |
| Weaviate and Weaviate Cloud | [weaviate](weaviate.md) | key-exchange |
| E2B sandboxes | [e2b](e2b.md) | key-exchange |
| Modal | [modal](modal.md) | key-exchange |
| Daytona sandboxes | [daytona](daytona.md) | key-exchange |
| nginx | [nginx](nginx.md) | key-exchange |
| Apache httpd | [apache-httpd](apache-httpd.md) | key-exchange |
| HAProxy | [haproxy](haproxy.md) | key-exchange |
| Caddy, FrankenPHP | [caddy](caddy.md) | key-exchange |
| Traefik | [traefik](traefik.md) | key-exchange |
| Kong Gateway, Kong AI Gateway, Konnect: client and upstream TLS, FIPS builds | [kong](kong.md) | key-exchange |
| Go | [go](go.md) | key-exchange |
| Node.js | [nodejs](nodejs.md) | key-exchange |
| Python | [python](python.md) | key-exchange |
| Rust | [rust](rust.md) | key-exchange |
| Java | [java](java.md) | key-exchange |
| gRPC | [grpc](grpc.md) | key-exchange |
| Bun | [bun](bun.md) | key-exchange |
| Deno | [deno](deno.md) | key-exchange |
| .NET: C#, F#, PowerShell 7, NuGet, dotnet images | [dotnet](dotnet.md) | key-exchange |
| C and C++: which TLS library is linked (OpenSSL, BoringSSL, AWS-LC, wolfSSL, Mbed TLS, GnuTLS, NSS) | [c-cpp](c-cpp.md) | key-exchange |
| Swift and Apple platforms: URLSession, Network.framework, CryptoKit, SwiftNIO | [swift-apple](swift-apple.md) | key-exchange |
| PHP | [php](php.md) | key-exchange |
| Ruby | [ruby](ruby.md) | key-exchange |
| Erlang/OTP, Elixir, Phoenix | [erlang-elixir](erlang-elixir.md) | key-exchange |
| npm registry: npm, pnpm, Yarn, Corepack, .npmrc mirrors | [npm](npm.md) | key-exchange |
| PyPI and conda: pip, uv, Poetry, pipx, conda, index mirrors, Trusted Publishing | [pypi](pypi.md) | key-exchange |
| crates.io: cargo, rustup, alternative registries, source replacement, Git dependencies | [crates-io](crates-io.md) | key-exchange |
| Maven Central and Gradle: Maven, Gradle, sbt, Ivy, settings.xml mirrors, Plugin Portal | [maven-central](maven-central.md) | key-exchange |
| Android: platform TLS, Conscrypt, OkHttp, Cronet, APK signing | [android](android.md) | key-exchange |
| Flutter and Dart | [flutter](flutter.md) | key-exchange |
| React Native and Expo | [react-native](react-native.md) | key-exchange |
| Electron | [electron](electron.md) | key-exchange |
| Tauri | [tauri](tauri.md) | key-exchange |
| Browsers: Chrome, Edge, Firefox, Safari | [browsers](browsers.md) | key-exchange |
| PostgreSQL, RDS and Aurora PostgreSQL, Cloud SQL, Neon, Supabase Postgres, PgBouncer | [postgresql](postgresql.md) | key-exchange |
| MySQL, MariaDB, RDS and Aurora MySQL, PlanetScale | [mysql](mysql.md) | key-exchange |
| Redis, Valkey, ElastiCache, Upstash | [redis](redis.md) | key-exchange |
| MongoDB server, drivers, mongosh, DocumentDB | [mongodb](mongodb.md) | key-exchange |
| Kafka, librdkafka, MSK, Confluent Cloud | [kafka](kafka.md) | key-exchange |
| Elasticsearch, OpenSearch | [elasticsearch](elasticsearch.md) | key-exchange |
| RabbitMQ, Amazon MQ | [rabbitmq](rabbitmq.md) | key-exchange |
| NATS | [nats](nats.md) | key-exchange |
| CockroachDB: SQL and node TLS, DB Console, CockroachDB Cloud | [cockroachdb](cockroachdb.md) | key-exchange |
| Oracle Database: 19c and 26ai, TCPS listener, sqlnet.ora, thick and thin drivers, Autonomous endpoints | [oracle-database](oracle-database.md) | key-exchange |
| ClickHouse and ClickHouse Cloud (server, Keeper, clickhouse-client, Python, Go, JDBC and Node clients) | [clickhouse](clickhouse.md) | key-exchange |
| Snowflake (account hosts, Snowsight, stages, key-pair auth, Python, JDBC, ODBC, Go and Node drivers) | [snowflake](snowflake.md) | key-exchange |
| Databricks (workspace and account hosts, JDBC, ODBC, SQL connectors, CLI, Databricks Connect, Cloud Fetch) | [databricks](databricks.md) | key-exchange |
| Kubernetes control plane: API server, kubelet, kubectl, client-go, EKS, GKE, AKS | [kubernetes](kubernetes.md) | key-exchange |
| etcd | [etcd](etcd.md) | key-exchange |
| cert-manager | [cert-manager](cert-manager.md) | auth-cert |
| containerd, nerdctl | [containerd](containerd.md) | key-exchange |
| Docker: dockerd, CLI, Desktop, BuildKit, buildx, Compose, Docker Hub | [docker](docker.md) | key-exchange |
| Quay, Red Hat registries | [quay](quay.md) | key-exchange |
| Harbor | [harbor](harbor.md) | key-exchange |
| Envoy | [envoy](envoy.md) | key-exchange |
| Envoy Gateway | [envoy-gateway](envoy-gateway.md) | key-exchange |
| Istio, ambient ztunnel | [istio](istio.md) | key-exchange |
| Linkerd | [linkerd](linkerd.md) | key-exchange |
| Cilium | [cilium](cilium.md) | key-exchange |
| ingress-nginx (Kubernetes community controller) | [ingress-nginx](ingress-nginx.md) | key-exchange |
| F5 NGINX Ingress Controller | [nginx-ingress-controller](nginx-ingress-controller.md) | key-exchange |
| NGINX Gateway Fabric | [nginx-gateway-fabric](nginx-gateway-fabric.md) | key-exchange |
| AWS: ALB, NLB, CloudFront, SDKs, KMS | [aws](aws.md) | key-exchange |
| Azure | [azure](azure.md) | key-exchange |
| Google Cloud: load balancers, Cloud Run, App Engine, Firebase, googleapis | [gcp](gcp.md) | key-exchange |
| Cloudflare | [cloudflare](cloudflare.md) | key-exchange |
| Oracle Cloud Infrastructure (OCI): API, identity, Vault, Object Storage, OCIR, load balancers | [oracle-cloud](oracle-cloud.md) | key-exchange |
| IBM Cloud: IAM, Key Protect, VPC, Cloud Object Storage, Container Registry, Code Engine | [ibm-cloud](ibm-cloud.md) | key-exchange |
| Alibaba Cloud: OpenAPI, RAM and STS, OSS, KMS, Container Registry, ALB, ESA | [alibaba-cloud](alibaba-cloud.md) | key-exchange |
| DigitalOcean: API, Spaces, App Platform, load balancers, managed databases, Droplets, doctl | [digitalocean](digitalocean.md) | key-exchange |
| Hetzner: Cloud API, Robot, Object Storage, Storage Box, load balancers, hcloud | [hetzner](hetzner.md) | key-exchange |
| OVHcloud: API, Public Cloud (OpenStack), Object Storage, KMS, load balancers | [ovhcloud](ovhcloud.md) | key-exchange |
| Vercel | [vercel](vercel.md) | key-exchange |
| Netlify | [netlify](netlify.md) | key-exchange |
| Heroku | [heroku](heroku.md) | key-exchange |
| Fly.io | [fly-io](fly-io.md) | key-exchange |
| Render | [render](render.md) | key-exchange |
| Railway | [railway](railway.md) | key-exchange |
| Supabase: API, storage, Postgres and poolers | [supabase](supabase.md) | key-exchange |
| Fastly | [fastly](fastly.md) | key-exchange |
| Akamai | [akamai](akamai.md) | key-exchange |
| Google Workspace and Gmail | [google-workspace](google-workspace.md) | key-exchange |
| Microsoft 365 and Exchange Online | [microsoft-365](microsoft-365.md) | key-exchange |
| Amazon SES | [amazon-ses](amazon-ses.md) | key-exchange |
| SendGrid | [sendgrid](sendgrid.md) | key-exchange |
| Postmark | [postmark](postmark.md) | key-exchange |
| Resend | [resend](resend.md) | key-exchange |
| Mailgun | [mailgun](mailgun.md) | key-exchange |
| Postfix | [postfix](postfix.md) | key-exchange |
| Exim | [exim](exim.md) | key-exchange |
| OpenSMTPD | [opensmtpd](opensmtpd.md) | key-exchange |
| DKIM, MTA-STS, DANE, S/MIME | [dkim](dkim.md) | auth-cert |
| DNSSEC and encrypted DNS resolvers | [dns-dnssec](dns-dnssec.md) | key-exchange |
| Stripe | [stripe](stripe.md) | key-exchange |
| PayPal | [paypal](paypal.md) | key-exchange |
| Square | [square](square.md) | key-exchange |
| Adyen | [adyen](adyen.md) | key-exchange |
| Twilio | [twilio](twilio.md) | key-exchange |
| Slack | [slack](slack.md) | key-exchange |
| Discord | [discord](discord.md) | key-exchange |
| Backblaze B2 | [backblaze-b2](backblaze-b2.md) | key-exchange |
| MongoDB Atlas | [mongodb-atlas](mongodb-atlas.md) | key-exchange |
| Algolia | [algolia](algolia.md) | key-exchange |
| Datadog | [datadog](datadog.md) | key-exchange |
| Sentry | [sentry](sentry.md) | key-exchange |
| New Relic | [new-relic](new-relic.md) | key-exchange |
| Grafana Cloud | [grafana-cloud](grafana-cloud.md) | key-exchange |
| PostHog | [posthog](posthog.md) | key-exchange |
| Honeycomb: API and OTLP ingest, UI, Refinery, OpenTelemetry Collector | [honeycomb](honeycomb.md) | key-exchange |
| Splunk: Enterprise, Universal Forwarder, Splunk Cloud Platform, HEC, Observability Cloud | [splunk](splunk.md) | key-exchange |
| PagerDuty: REST and Events APIs, web app, webhooks | [pagerduty](pagerduty.md) | key-exchange |
| Twilio Segment: Tracking API, Public API, Profile API, Analytics.js CDN | [segment](segment.md) | key-exchange |
| Amplitude: ingestion, Dashboard REST and Export APIs, Experiment, Session Replay | [amplitude](amplitude.md) | key-exchange |
| Fivetran: REST API, dashboard, Hybrid Deployment Agent, database and SSH tunnel hops | [fivetran](fivetran.md) | key-exchange |
| dbt Cloud (dbt platform): access URLs and cells, Discovery and Semantic Layer APIs, dbt Core, dbt CLI | [dbt-cloud](dbt-cloud.md) | key-exchange |
| Airtable: REST API, attachment upload and download, web app and OAuth | [airtable](airtable.md) | key-exchange |
| Vonage: Communications APIs (Nexmo), Video API (OpenTok), SIP | [vonage](vonage.md) | key-exchange |
| Wasabi: S3 endpoints, IAM, STS, console | [wasabi](wasabi.md) | key-exchange |
| Auth0 | [auth0](auth0.md) | auth-cert |
| Okta | [okta](okta.md) | key-exchange |
| Microsoft Entra ID | [entra-id](entra-id.md) | key-exchange |
| Google sign-in, Identity Platform, Firebase Auth | [google-identity](google-identity.md) | auth-cert |
| Amazon Cognito | [aws-cognito](aws-cognito.md) | key-exchange |
| Clerk | [clerk](clerk.md) | auth-cert |
| WorkOS | [workos](workos.md) | auth-cert |
| Keycloak | [keycloak](keycloak.md) | key-exchange |
| Supabase Auth | [supabase-auth](supabase-auth.md) | auth-cert |
| Tailscale | [tailscale](tailscale.md) | key-exchange |
| NetBird: peer tunnels (ML-KEM pre-shared key), Cloud and self-hosted control plane, relays | [netbird](netbird.md) | key-exchange |
| WireGuard | [wireguard](wireguard.md) | key-exchange |
| strongSwan, IPsec, site-to-site VPN | [strongswan](strongswan.md) | key-exchange |
| OpenVPN | [openvpn](openvpn.md) | key-exchange |
| age, rage | [age](age.md) | key-exchange |
| SOPS, Sealed Secrets, git-crypt | [sops](sops.md) | key-exchange |
| GPG, OpenPGP | [gpg](gpg.md) | key-exchange |
| Google Cloud KMS | [gcp-kms](gcp-kms.md) | signing-root |
| HashiCorp Vault | [vault](vault.md) | key-exchange |
| 1Password: apps, op CLI, Connect, SDKs | [1password](1password.md) | key-exchange |
| Bitwarden: clients, bw and bws CLIs, Secrets Manager, self-hosted | [bitwarden](bitwarden.md) | key-exchange |
| Infisical | [infisical](infisical.md) | key-exchange |
| Doppler | [doppler](doppler.md) | key-exchange |
| Teleport | [teleport](teleport.md) | key-exchange |
| Hardware keys and HSMs: YubiKey, TPM, Secure Enclave, cloud HSMs | [hsm-hardware-keys](hsm-hardware-keys.md) | signing-root |
| Release and update signing | [release-signing](release-signing.md) | signing-root |
| Sigstore, cosign, container signing | [sigstore-cosign](sigstore-cosign.md) | signing-root |
| Private PKI, mTLS | [private-pki-mtls](private-pki-mtls.md) | auth-cert |
| JWT, JOSE | [jwt-jose](jwt-jose.md) | auth-cert |
| Passkeys, WebAuthn | [webauthn-passkeys](webauthn-passkeys.md) | auth-cert |
| AES and hash sizes | [symmetric](symmetric.md) | symmetric |
| Public WebPKI, Git signing, Authenticode, firmware, Apple, npm, PyPI, disk encryption | [watchlist](watchlist.md) | varies |

Local additions (not upstream): [triage](triage.md) (findings about the repo itself), [under-attack](under-attack.md) (committed keys, stored ciphertext, a suspected downgrade), [regression-tests](regression-tests.md) (keeping a fix from coming back), [report-format](report-format.md) (record, scorecard, breakdown and report layout).
