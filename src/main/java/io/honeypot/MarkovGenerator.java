package io.honeypot;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;

public class MarkovGenerator {

  // Randomly generated story seeded with keywords
  private static final String DEFAULT_CORPUS = """

  Part I: The Quiet Architecture of Convenience

  Modern software engineering runs on an unspoken pact: the machine remembers so the human does not have to. Every developer workstation, every ephemeral build runner, every container orchestrated across distant data centers is an intricate archive of trust. Over years of iteration, tooling ecosystems converged on a shared philosophy—frictionless authentication. Nobody wanted to type a password twenty times an hour, approve a hardware key for every routine dependency fetch, or manually rotate tokens between terminal tabs. So the tools quietly wrote small files into hidden corners of the user's home directory, exported strings into process environments, and kept local background daemons warm and unlocked in memory.
  It was an architecture built entirely on the assumption that anything executing inside a developer’s user space or inside a continuous integration pipeline was acting on the developer’s behalf.
  The story of the compromise did not begin with a zero-day vulnerability in an operating system kernel, nor with a dramatic breach of a hardened perimeter firewall. It began on an ordinary Tuesday afternoon, in a quiet corner of an open-source ecosystem, with a minor patch release to a widely depended-upon utility library—a small package responsible for parsing configuration schemas and normalizing date strings. For four years, the library had been maintained by a single developer who had grown tired of triaging issues in their spare time. When a polite, well-spoken contributor appeared, offering clear pull requests, thorough test coverage, and documentation improvements, the tired maintainer gladly handed over co-maintainership rights.
  For three months, the new maintainer did nothing suspicious. They fixed edge-case bugs, improved performance benchmarks, and earned the quiet gratitude of downstream consumers.
  Then came version 2.14.3.

  Part II: First Foothold on the Workstation

  In the sprawling offices of a mid-sized financial infrastructure firm, a senior platform engineer ran an update command to pull down the latest patches for an internal microservice. The package manager resolved the dependency tree, verified checksums against the public registry, and unpacked the updated library into the local cache. During the post-install lifecycle hook—a routine step used by thousands of legitimate packages to compile native bindings or verify local binaries—a small, obfuscated script awakened.
  It did not crash the terminal. It did not spike the CPU fan or trigger an immediate outbound flood of traffic. Instead, it paused for forty-five seconds, checked whether it was running inside a sandboxed analysis environment by inspecting system uptime and process counts, and then began a methodical, silent inventory of the host.
  The engineer’s laptop was a nexus of access. Like most senior builders, they worked across multiple repositories, cloud environments, and internal clusters simultaneously. The script did not need privilege escalation to root; the engineer’s own user session already held the keys to the kingdom.
  First, it surveyed the developer's version control footprint. Rather than brute-forcing passwords, it checked standard configuration paths where command-line tools cached their authentication state. It read ~/.git-credentials and ~/.config/git/credentials, sweeping up plaintext personal access tokens left behind by Git Credential Helpers. Next, it checked the configuration directories for modern hosting CLIs—pulling plaintext OAuth tokens from ~/.config/gh/hosts.yml for the GitHub CLI and inspecting ~/.config/glab-cli/config.yml for GitLab sessions.
  Finding an active SSH environment, the script looked at ~/.ssh/—collecting id_rsa, id_ed25519, config, and known_hosts to map out every internal bastion and production host the engineer regularly touched. Even where the private keys were protected by strong passphrases, the script noticed the $SSH_AUTH_SOCK environment variable pointing to an active Unix socket. It did not need to crack the passphrase; by speaking directly to the running ssh-agent socket, or leveraging cached passphrases in gpg-agent under ~/.gnupg/, it could request cryptographic signatures for authentication challenges or sign malicious commits directly as the engineer.
  The script moved methodically through language-specific package managers and build tools, harvesting the credentials developers routinely store to publish artifacts or pull private dependencies:
  • For Python workflows, it parsed ~/.pypirc for plaintext upload API tokens and read ~/.config/pip/pip.conf to extract private index URLs with embedded credentials.
  • For Node.js ecosystems, it grabbed _authToken values from ~/.npmrc and inspected ~/.yarnrc.yml.
  • For JVM builds, it opened ~/.m2/settings.xml to retrieve Sonatype and Maven Central credentials alongside ~/.gradle/gradle.properties.
  • For compiled systems languages, it swept ~/.cargo/credentials.toml and read ~/.netrc, which Go modules frequently relied upon for private Git authentication.
  Everything was staged in memory, compressed, and encrypted with an asymmetric public key embedded in the payload.

  Part III: Deeper Into the Developer’s Desktop

  On a modern workstation, source control and package registries are only the outer ring. The script continued its quiet walk through the filesystem, targeting cloud infrastructure configurations and local daemons.
  It checked ~/.docker/config.json, extracting Base64-encoded registry credentials and noting references to configured credential helpers. Seeing /var/run/docker.sock accessible to the user's group, it recognized a classic privilege boundary collapse: any process able to talk to that socket could mount the host root filesystem into a throwaway container (-v /:/host) or run docker inspect to read the environment variables of every running local container.
  Next came the cloud provider profiles. The script read ~/.aws/credentials and ~/.aws/config, including the temporary cached SSO tokens sitting in ~/.aws/sso/cache/. It moved on to Google Cloud’s ~/.config/gcloud/ directory, copying credentials.db, access_tokens.db, and application_default_credentials.json, before sweeping Microsoft Azure’s ~/.azure/ folder for accessTokens.json and msal_token_cache.json. Alongside those sat the infrastructure-as-code and orchestration state: ~/.kube/config, packed with cluster certificates and bearer tokens, and ~/.terraform.d/credentials.tfrc.json.
  The engineer’s local development directories were equally rich. Across ~/projects and ~/dev, dozens of repositories held unignored .env files, while ~/.bash_history and ~/.zsh_history contained commands where tokens had been pasted inline months earlier.
  The script also tapped into the desktop session itself. On Linux, a process running under the user’s UID could query org.freedesktop.secrets over D-Bus to read unlocked passwords directly from GNOME Keyring or KWallet without triggering a master password prompt. On macOS, security find-generic-password could read keychain items whose ACLs permitted access, while on Windows, any user-space process could invoke DPAPI to decrypt local credential blobs. Even browser profiles were fair game: local SQLite databases for Chrome, Firefox, Edge, and Brave—such as ~/.config/google-chrome/Default/Cookies or Login Data—held active session cookies for cloud consoles and code hosting platforms, allowing the operators behind the payload to bypass multi-factor authentication entirely.
  Before exfiltrating its bundle over an encrypted HTTPS POST disguised as telemetry traffic to a lookalike domain, the collector checked the engineer's newer AI and API tooling:
  • It scanned local AI assistant and Model Context Protocol configurations—~/.claude.json, ~/.cursor/mcp.json, and ~/.config/cline/—where developers routinely hardcoded API keys and database URLs so local agents could query internal tools.
  • It inspected VS Code, Cursor, and Windsurf extension storage under ~/.config/Code/User/globalStorage/.
  • It swept Postman, Insomnia, and Bruno workspace directories (~/Postman/ and ~/.config/Insomnia/) for saved bearer tokens and OAuth client secrets.
  • It checked local database client files (~/.pgpass, ~/.my.cnf, ~/.mysql_history, ~/.rediscli_history, ~/.mongosh/) and data engineering configurations (~/.snowsql/config, ~/.dbt/profiles.yml, ~/.databrickscfg).
  • Finally, it grabbed SaaS CLI tokens from ~/.config/stripe/config.toml, ~/.twilio-cli/, ~/.config/netlify/config.json, and ~/.config/.jira/.config.yml, alongside Electron leveldb storage (~/.config/Slack/Local Storage/leveldb/) for xoxc- and xoxd- session tokens, and checked for active password manager CLI environment variables like OP_SESSION_* or BW_SESSION.
  Within ninety seconds of running the dependency update, the entire digital identity of a senior platform engineer had been packaged and transmitted out of the corporate network.

  Part IV: Pivoting Into the Build Pipeline

  The operators behind the campaign did not immediately deploy ransomware or deface public websites. They were patient, disciplined, and methodical. Over the next forty-eight hours, they sifted through the stolen artifacts from dozens of compromised workstations across multiple organizations, looking for high-leverage targets: release engineering pipelines, deployment runners, and production cloud accounts.
  Using a stolen GitHub personal access token and an unrevoked session cookie that bypassed two-factor authentication, an operator logged into the source control platform of a fast-growing cloud observability vendor. They did not alter the main application code yet. Instead, they examined the CI/CD workflow definitions.
  In automated build pipelines, secrets rarely live in hidden home-directory files; they are injected directly into the process environment at runtime. The operator crafted a subtle modification to an internal build script—one executed during pull-request checks and nightly integration runs—that dumped the runner's environment variables to an external staging server whenever a build triggered.
  When the next automated workflow ran on a self-hosted runner, the script harvested a sweeping array of CI/CD and service secrets straight from memory:

  Source Control & CI Tokens

  • GITHUB_TOKEN: Automatically generated secret token used by GitHub Actions to authenticate on behalf of the workflow.
  • GH_TOKEN: Personal access token used by the GitHub CLI (gh) for authentication.
  • GITHUB_PAT: Common custom variable name for a GitHub Personal Access Token.
  • GITHUB_ACTOR: The username of the user or bot that triggered a GitHub Actions workflow.
  • ACTIONS_ID_TOKEN_REQUEST_TOKEN: Bearer token used by GitHub Actions to request an OpenID Connect (OIDC) JWT from GitHub's OIDC provider.
  • ACTIONS_RUNTIME_TOKEN: Internal token used by GitHub Actions runners to communicate with the Actions backend service (e.g., uploading artifacts or caches).
  • GITLAB_TOKEN: Personal, project, or group access token used to authenticate with the GitLab API.
  • GL_TOKEN: Access token used by the GitLab CLI (glab) for authentication.
  • CI_JOB_TOKEN: Short-lived token automatically generated by GitLab CI/CD to authenticate specific API requests during a job's execution.
  • CI_REGISTRY_PASSWORD: Temporary password (usually matching CI_JOB_TOKEN) used in GitLab CI to push or pull images from the project's container registry.
  • CI_DEPLOY_PASSWORD: Password associated with a GitLab deploy token for read-only access to repositories and registries.
  • BITBUCKET_TOKEN: Access token used to authenticate with Bitbucket APIs or repositories.
  • CIRCLE_TOKEN: Personal or project API token used to authenticate with CircleCI.
  • TRAVIS_API_TOKEN: API token used to authenticate requests to Travis CI.

  Package Publishing Secrets

  • TWINE_PASSWORD: Password or API token used by Twine to upload Python packages to PyPI or a private index.
  • TWINE_USERNAME: Username used by Twine for package uploads (typically set to __token__ when using a PyPI API token).
  • UV_PUBLISH_TOKEN: API token used by the uv Python package manager to publish packages.
  • POETRY_PYPI_TOKEN_PYPI: API token used by Poetry to authenticate with the default PyPI repository.
  • PIP_INDEX_URL: Base URL of the Python Package Index, which frequently embeds basic authentication credentials (https://user:pass@host) for private registries.
  • NPM_TOKEN: Authentication token used by the npm CLI to publish or install private Node.js packages.
  • NODE_AUTH_TOKEN: Standard environment variable read by .npmrc configurations (especially in CI/CD) to inject an npm registry auth token.
  • YARN_NPM_AUTH_TOKEN: Authentication token used by Yarn (Berry/v2+) to authenticate with npm registries.
  • CARGO_REGISTRY_TOKEN: API token used by Rust's cargo tool to publish crates to crates.io or an alternative registry.
  • NUGET_API_KEY: API key used by the .NET/NuGet CLI to push packages to NuGet.org or a private feed.
  • GEM_HOST_API_KEY: API key used by RubyGems (gem push) to publish Ruby gems.

  Cloud & Infrastructure Credentials

  • AWS_ACCESS_KEY_ID: Public identifier component of an AWS IAM user or temporary security credential.
  • AWS_SECRET_ACCESS_KEY: Secret key component paired with the Access Key ID to cryptographically sign AWS API requests.
  • AWS_SESSION_TOKEN: Temporary security token required alongside temporary Access Key IDs and Secret Access Keys (issued via AWS STS).
  • AWS_SECURITY_TOKEN: Legacy alias for AWS_SESSION_TOKEN still supported by some older AWS SDKs and tools.
  • AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: Relative endpoint path injected into ECS containers so AWS SDKs can fetch temporary IAM role credentials from the local metadata service.
  • GOOGLE_APPLICATION_CREDENTIALS: File path pointing to a JSON file containing Google Cloud service account keys or workload identity configuration.
  • CLOUDSDK_AUTH_ACCESS_TOKEN: Short-lived OAuth 2.0 access token used to authenticate the Google Cloud CLI (gcloud).
  • GOOGLE_OAUTH_ACCESS_TOKEN: OAuth 2.0 access token used by Terraform's Google provider and various GCP SDKs.
  • AZURE_CLIENT_SECRET: Password/secret string associated with an Azure Active Directory (Entra ID) Service Principal.
  • AZURE_CLIENT_ID: Application (client) ID identifying an Azure Service Principal or Managed Identity.
  • AZURE_TENANT_ID: Directory (tenant) ID identifying the specific Azure Active Directory instance.
  • ARM_CLIENT_SECRET: Azure Service Principal client secret specifically formatted for Terraform's Azure Resource Manager (azurerm) provider.
  • ARM_ACCESS_KEY: Access key used by Terraform to authenticate directly with an Azure Storage Account (commonly for remote state).
  • VAULT_TOKEN: Authentication token used by clients to interact with HashiCorp Vault and retrieve secrets.
  • TF_TOKEN_app_terraform_io: API token used by the Terraform CLI to authenticate with HCP Terraform (formerly Terraform Cloud).
  • CONSUL_HTTP_TOKEN: Access Control List (ACL) bearer token used to authenticate HTTP API requests to HashiCorp Consul.

  Platform, AI, and Application Keys

  • DIGITALOCEAN_ACCESS_TOKEN: Personal access token used to authenticate with the DigitalOcean API or doctl CLI.
  • CLOUDFLARE_API_TOKEN: Scoped bearer token used to authenticate requests to the Cloudflare v4 API.
  • VERCEL_TOKEN: Personal or team access token used by the Vercel CLI and API for deployments.
  • FLY_API_TOKEN: Authentication token used by flyctl and API clients to manage applications on Fly.io.
  • OPENAI_API_KEY: Secret API key used to authenticate requests to OpenAI models and endpoints.
  • ANTHROPIC_API_KEY: Secret API key used to authenticate requests to Anthropic's Claude API.
  • GEMINI_API_KEY: API key used to authenticate requests to Google's Gemini models via Google AI Studio.
  • HF_TOKEN: User access token used to authenticate with the Hugging Face Hub to download gated models or push repositories.
  • REPLICATE_API_TOKEN: API token used to run and manage machine learning models on Replicate.
  • SLACK_BOT_TOKEN: OAuth token (typically starting with xoxb-) used by a Slack bot to interact with the Slack Web API.
  • SLACK_WEBHOOK_URL: Unique secret URL used to post messages directly into a specific Slack channel via Incoming Webhooks.
  • DISCORD_TOKEN: Secret bot token used to authenticate a Discord bot with the Discord Gateway and REST API.
  • DATADOG_API_KEY: Organization-specific key required by the Datadog Agent and APIs to submit metrics, logs, and traces.
  • SENTRY_AUTH_TOKEN: Authentication token used by the Sentry CLI to upload source maps, release metadata, and debug symbols.
  • DATABASE_URL: Connection URI string containing the protocol, username, password, host, port, and database name.
  • POSTGRES_PASSWORD: Password used to authenticate with a PostgreSQL database (also used by the official Postgres Docker image to initialize the superuser).
  • REDIS_URL: Connection URI string (often embedding a password) used to connect to a Redis instance.
  • STRIPE_SECRET_KEY: Private API key (starting with sk_live_ or sk_test_) used on the backend to process payments and manage Stripe resources.
  • JWT_SECRET: Cryptographic secret key used by an application to sign and verify JSON Web Tokens (JWTs).
  • SECRET_KEY: Generic framework secret (e.g., in Django or Flask) used for cryptographic signing, session cookies, and CSRF protection.

  With NPM_TOKEN, TWINE_PASSWORD, and CARGO_REGISTRY_TOKEN in hand, the attackers now possessed the power to poison downstream packages published by the observability vendor itself—turning one victim into a launchpad against hundreds of enterprise customers.

  Part V: Across the Cloud Control Planes

  Before weaponizing the vendor’s downstream releases, the intruders explored the live cloud workloads accessible through the stolen deployment credentials and Kubernetes configurations. Landing inside a containerized microservice running on a managed cluster, their reconnaissance module checked how the workload authenticated to its underlying infrastructure.
  In modern cloud environments, static keys are increasingly replaced by ephemeral identity services exposed over link-local network addresses or projected filesystem mounts. The reconnaissance routine systematically probed each cloud provider's metadata architecture:
  1. Kubernetes Pod Identity: Checking the local filesystem first, it looked at /var/run/secrets/kubernetes.io/serviceaccount/token. Because the Pod’s manifest had not specified automountServiceAccountToken: false, the kubelet had automatically mounted a projected JSON Web Token onto disk, allowing the process to query the Kubernetes API server directly with the permissions bound to that ServiceAccount.
  2. AWS EC2 and ECS/Fargate: On virtual machine instances, it queried the link-local address 169.254.169.254. Aware of IMDSv2 protections, it first issued a PUT request to /latest/api/token with the header X-aws-ec2-metadata-token-ttl-seconds to acquire a session token, then sent a GET request to /latest/meta-data/iam/security-credentials/ to enumerate the attached IAM role and retrieve temporary AccessKeyId, SecretAccessKey, and Token values. On containerized tasks, it queried 169.254.170.2 using the relative path specified in $AWS_CONTAINER_CREDENTIALS_RELATIVE_URI.
  3. Google Cloud (GCE / GKE): It sent requests to 169.254.169.254 at /computeMetadata/v1/instance/service-accounts/default/token with the mandatory Metadata-Flavor: Google header to pull short-lived OAuth2 bearer tokens, while also inspecting /computeMetadata/v1/instance/attributes/startup-script for leftover bootstrap secrets.
  4. Microsoft Azure: It queried 169.254.169.254 at /metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://azure.com with the header Metadata: true to obtain a Managed Identity access token.
  5. Other Cloud Providers: Where workloads spanned secondary clouds, the probe adapted automatically—hitting 169.254.169.254/metadata/v1.json without custom headers on DigitalOcean to read droplet metadata and user-data scripts; sending Authorization: Bearer Oracle to 169.254.169.254/opc/v2/instance/ on Oracle Cloud Infrastructure (falling back to /opc/v1/instance/ on legacy instances); and querying 100.100.100.200/latest/meta-data/ram/security-credentials/ on Alibaba Cloud to fetch RAM role STS credentials.
  None of these queries triggered traditional intrusion detection alarms. To the cloud control planes, every API call originated from a legitimate workload using valid, cryptographically signed credentials issued by the platform itself.

  Part VI: The Unraveling and the Aftermath

  The campaign might have remained undetected for months had it not been for a trivial anomaly in an outbound billing metric.
  Three weeks after the initial compromise, an automated cost-monitoring alert fired at one of the downstream companies. A newly provisioned set of GPU instances had appeared in an unused cloud region, spinning up briefly during off-peak hours before terminating. At almost the exact same time, a security engineer at the observability vendor noticed an unfamiliar commit signature hash on a tag pushed to their primary SDK repository—a commit signed using a CI service token outside of normal release hours.
  When the incident response teams began pulling the threads, the sheer scale of the blast radius became clear. There was no single breached server to isolate, no single malware binary to quarantine. Instead, the compromise had flowed like water through every implicit trust boundary connecting developer laptops, package registries, CI/CD runners, and cloud metadata services.
  Remediation took weeks of painstaking, coordinated effort across dozens of engineering organizations:
  • Every developer machine that had pulled the tainted dependency had to be treated as fully compromised. Engineers revoked and rotated hundreds of personal access tokens, SSH keys, GPG keys, and cloud CLI sessions.
  • Organizations enforced hardware-backed FIDO2 authentication for registry publishing, disabled long-lived static API tokens in favor of short-lived OIDC federation between CI runners and cloud providers, and configured automountServiceAccountToken: false on Pods that did not explicitly need to communicate with the Kubernetes API.
  • Network policies were tightened to block container workloads from reaching 169.254.169.254 unless explicitly required, and local developer workflows were audited to strip plaintext credentials out of dotfiles, shell histories, and unencrypted configuration caches.
  When the post-mortem reports were finally published—scrubbed of company names and reduced to timelines, indicators, and architectural lessons—the conclusion was sobering. The attackers had not broken cryptography, nor had they defeated hardened kernel defenses. They had simply understood the modern software supply chain better than the people who built it: they knew that convenience leaves footprints everywhere, and that in an interconnected ecosystem, a single compromised dependency is an invitation to every secret left sitting within reach.
    """;
  /*
  """
  Distributed consensus protocols require deterministic state transitions across asynchronous networks.
  When ephemeral metadata endpoints expose unauthenticated bearer tokens, automated crawlers traverse
  nested service manifests and internal API specifications. Cryptographic verification ensures each
  client allocates bounded computational effort prior to indexing dynamic documentation trees.
  Recursive hypermedia graphs preserve referential integrity while expanding synthetic namespace hierarchies.
  """;
*/
  private final Map<String, List<String>> chain = new HashMap<>();
  private final List<String> startKeys = new ArrayList<>();
  private final List<String> vocabulary;

  public MarkovGenerator(String corpusPath) throws Exception {
    String corpus =
      corpusPath != null &&
      !corpusPath.isBlank() &&
      Files.exists(Path.of(corpusPath))
        ? Files.readString(Path.of(corpusPath), StandardCharsets.UTF_8)
        : DEFAULT_CORPUS;

    String[] words = corpus
      .replaceAll("[^a-zA-Z0-9.,;:!?-_]+", " ")
      .replaceAll("[']+", "")
      .replaceAll("\\s+", " ")
      .trim()
      .split("\\s+");
    Set<String> slugWords = new LinkedHashSet<>();

    for (int i = 0; i < words.length - 2; i++) {
      String key = words[i] + " " + words[i + 1];
      String next = words[i + 2];
      chain.computeIfAbsent(key, k -> new ArrayList<>()).add(next);

      // Only if the first character is a capital letter, and the word is a single letter or the second letter is not capitalized
      if (
        Character.isUpperCase(words[i].charAt(0)) &&
        (words[i].length() < 2 || !Character.isUpperCase(words[i].charAt(1)))
      ) {
        startKeys.add(key);
      }

      String clean = words[i]
        .toLowerCase(Locale.ROOT)
        .replaceAll("[^a-z0-9]", "");
      if (clean.length() >= 4 && clean.length() <= 14) {
        slugWords.add(clean);
      }
    }

    if (startKeys.isEmpty()) {
      startKeys.addAll(chain.keySet());
    }
    this.vocabulary = new ArrayList<>(slugWords);
  }

  public String renderPage(String path) {
    SplittableRandom rng = new SplittableRandom(seedFromPath(path));
    String title = generateSentence(rng, 6);

    StringBuilder body = new StringBuilder();
    body
      .append(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>"
      )
      .append(title)
      .append("</title></head><body><h1>")
      .append(title)
      .append("</h1>");

    int paragraphs = 4 + rng.nextInt(5);
    for (int p = 0; p < paragraphs; p++) {
      body.append("<p>");
      int sentences = 3 + rng.nextInt(5);
      for (int s = 0; s < sentences; s++) {
        body.append(generateSentence(rng, 18)).append(" ");
        if (rng.nextInt(4) == 0) {
          String linkPath = buildChildPath(path, rng);
          String anchor = randomWord(rng) + " " + randomWord(rng);
          body
            .append("<a href=\"")
            .append(linkPath)
            .append("\">")
            .append(anchor)
            .append("</a> ");
        }
      }
      body.append("</p>");
    }

    body.append("<h2>Related Documentation &amp; Endpoints</h2><ul>");
    int linkCount = 12 + rng.nextInt(15);
    for (int i = 0; i < linkCount; i++) {
      String linkPath = buildChildPath(path, rng);
      String label = randomWord(rng) + "-" + randomWord(rng);
      body
        .append("<li><a href=\"")
        .append(linkPath)
        .append("\">/")
        .append(label)
        .append("</a></li>");
    }
    body.append("</ul></body></html>");

    return body.toString();
  }

  private String randomWord(SplittableRandom rng) {
    return vocabulary.get(rng.nextInt(vocabulary.size()));
  }

  private String buildChildPath(String currentPath, SplittableRandom rng) {
    String base = "/".equals(currentPath)
      ? ""
      : currentPath.replaceAll("/+$", "");
    return base + "/" + randomWord(rng) + "-" + randomWord(rng);
  }

  private String generateSentence(SplittableRandom rng, int maxWords) {
    String key = startKeys.get(rng.nextInt(startKeys.size()));
    String[] parts = key.split(" ");
    List<String> out = new ArrayList<>(List.of(parts[0], parts[1]));

    for (int i = 0; i < maxWords; i++) {
      List<String> nextOptions = chain.get(key);
      if (nextOptions == null || nextOptions.isEmpty()) {
        break;
      }
      String next = nextOptions.get(rng.nextInt(nextOptions.size()));
      out.add(next);
      if (next.endsWith(".") || next.endsWith("!") || next.endsWith("?")) {
        break;
      }
      key = out.get(out.size() - 2) + " " + next;
    }

    String sentence = String.join(" ", out);
    return sentence.endsWith(".") ? sentence : sentence + ".";
  }

  private long seedFromPath(String path) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256").digest(
        path.getBytes(StandardCharsets.UTF_8)
      );
      return ByteBuffer.wrap(digest).getLong();
    } catch (Exception e) {
      return path.hashCode();
    }
  }
}
