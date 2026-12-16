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
  Once upon a time, in a dimly lit apartment humming with the gentle fan noise of a maxed-out developer workstation, lived an engineer named Tom. Tom believed in moving fast, breaking things, and—above all else—never typing a password twice. To Tom, security prompts were mere speed bumps on the highway to production.
  One Tuesday evening, Tom decided to install a shiny new command-line utility he found on a forum—a tool promised to format his JSON ten milliseconds faster than jq. He ran the install script with a confident slap of the Enter key. Little did Tom know, he had just invited a tiny, meticulous digital gremlin named Scavenger into his user space.
  Scavenger woke up in Tom’s home directory, stretched its virtual legs, and rubbed its hands together. It didn't need a zero-day kernel exploit. It didn't need to crack a single cipher. Tom had left the keys to the entire kingdom neatly alphabetized in his dot-files.

  Act I: The Home Directory Harvest

  Scavenger started with the basics: Source Control and SSH.
  First, it peeked into ~/.git-credentials and ~/.config/git/credentials, smiling at the rows of gleaming plaintext tokens sitting there courtesy of Git’s credential helper. Next door, it found ~/.config/gh/hosts.yml for the GitHub CLI and ~/.config/glab-cli/config.yml for GitLab, neither of which Tom had bothered to wire up to an OS keyring.
  Moving on to ~/.ssh/, Scavenger scooped up id_rsa, id_ed25519, config, and known_hosts. One of the private keys actually had a passphrase! Scavenger chuckled, checked $SSH_AUTH_SOCK, and connected straight to the running ssh-agent Unix socket. Why crack a passphrase when you can politely ask the unlocked agent to sign authentication challenges—and even malicious Git commits—on your behalf? Right beside it, ~/.gnupg/ had gpg-agent warm and cached, letting Scavenger invoke gpg --decrypt on Tom's local pass password store without a single prompt.
  Feeling ambitious, Scavenger raided Tom’s Language & Package Registries:
  • Python: ~/.pypirc yielded plaintext PyPI upload API tokens, while ~/.config/pip/pip.conf gave up private index URLs with credentials baked right into the string.
  • Node.js: ~/.npmrc handed over _authToken values, and ~/.yarnrc.yml chipped in for good measure.
  • Java: ~/.m2/settings.xml surrendered Sonatype and Maven Central tokens alongside ~/.gradle/gradle.properties.
  • Rust & Go: ~/.cargo/credentials.toml was sitting wide open, and ~/.netrc—Tom's favorite shortcut for private Go modules and the Heroku CLI—practically threw its secrets at the gremlin.

  Act II: The Cloud & Infrastructure Vault

  Now warmed up, Scavenger went hunting for cloud infrastructure.
  It cracked open ~/.docker/config.json, decoding the Base64 registry credentials with a yawn. Then came the big three:
  1. AWS: ~/.aws/credentials and ~/.aws/config were goldmines, complete with fresh SSO tokens sitting in ~/.aws/sso/cache/.
  2. GCP: Over in ~/.config/gcloud/, Scavenger vacuumed up credentials.db, access_tokens.db, and application_default_credentials.json.
  3. Azure: ~/.azure/ dutifully provided accessTokens.json and msal_token_cache.json.
  To top off the infrastructure sweep, Scavenger grabbed ~/.kube/config—taking every cluster certificate and bearer token—and ~/.terraform.d/credentials.tfrc.json so it could rewrite Tom’s cloud architecture from scratch if it felt like it.

  Act III: The Environment & Local Workspace

  Scavenger then inspected the active shell’s environment variables, reading them like a menu at a five-star buffet:
  • CI/CD & Git: GITHUB_TOKEN, GH_TOKEN, GITHUB_PAT, GITHUB_ACTOR, ACTIONS_ID_TOKEN_REQUEST_TOKEN, ACTIONS_RUNTIME_TOKEN, GITLAB_TOKEN, GL_TOKEN, CI_JOB_TOKEN, CI_REGISTRY_PASSWORD, CI_DEPLOY_PASSWORD, BITBUCKET_TOKEN, CIRCLE_TOKEN, and TRAVIS_API_TOKEN.
  • Package Publishers: TWINE_PASSWORD, TWINE_USERNAME, UV_PUBLISH_TOKEN, POETRY_PYPI_TOKEN_PYPI, PIP_INDEX_URL, NPM_TOKEN, NODE_AUTH_TOKEN, YARN_NPM_AUTH_TOKEN, CARGO_REGISTRY_TOKEN, NUGET_API_KEY, and GEM_HOST_API_KEY.
  • Cloud & Infra: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_SECURITY_TOKEN, AWS_CONTAINER_CREDENTIALS_RELATIVE_URI, GOOGLE_APPLICATION_CREDENTIALS, CLOUDSDK_AUTH_ACCESS_TOKEN, GOOGLE_OAUTH_ACCESS_TOKEN, AZURE_CLIENT_SECRET, AZURE_CLIENT_ID, AZURE_TENANT_ID, ARM_CLIENT_SECRET, ARM_ACCESS_KEY, VAULT_TOKEN, TF_TOKEN_app_terraform_io, CONSUL_HTTP_TOKEN, DIGITALOCEAN_ACCESS_TOKEN, CLOUDFLARE_API_TOKEN, VERCEL_TOKEN, and FLY_API_TOKEN.
  • AI, Messaging & App Secrets: OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY, HF_TOKEN, REPLICATE_API_TOKEN, SLACK_BOT_TOKEN, SLACK_WEBHOOK_URL, DISCORD_TOKEN, DATADOG_API_KEY, SENTRY_AUTH_TOKEN, DATABASE_URL, POSTGRES_PASSWORD, REDIS_URL, STRIPE_SECRET_KEY, JWT_SECRET, and SECRET_KEY.
  For desert, Scavenger crawled through ~/projects and ~/dev, hoovering up dozens of forgotten .env files, before scrolling through ~/.bash_history and ~/.zsh_history where Tom had occasionally pasted raw API keys into curl commands during late-night debugging sessions.

  Act IV: Databases, IDEs, and Desktop Session Hijacking

  Tom was currently logged into his desktop session, which meant all the locks were off from the inside.
  Scavenger checked his Data Engineering & Database tools:
  • ~/.pgpass gave up plaintext hostname:port:database:username:password lines.
  • ~/.my.cnf revealed [client] password blocks, supplemented by ~/.mysql_history.
  • ~/.rediscli_history and ~/.mongosh/ history files coughed up connection strings with embedded passwords.
  • ~/.snowsql/config, ~/.dbt/profiles.yml, and ~/.databrickscfg handed over long-lived data warehouse keys and personal access tokens.
  Next, Scavenger rummaged through Tom's Local Dev & AI Tooling:
  • IDEs: Inside ~/.config/Code/User/globalStorage/ (and the parallel folders for Cursor and Windsurf), Scavenger rifled through extension storage used by Copilot, AWS Toolkit, GitLens, and database plugins.
  • AI & MCP Configs: In ~/.claude.json, ~/.cursor/mcp.json, and ~/.config/cline/, Scavenger laughed at the hardcoded ANTHROPIC_API_KEY, GITHUB_TOKEN, and database URLs Tom had pasted in to wire up his Model Context Protocol servers.
  • API Clients: ~/Postman/ and ~/.config/Insomnia/ yielded exported workspace JSONs and SQLite files brimming with saved Bearer tokens and OAuth client secrets.
  • SaaS CLIs: ~/.config/stripe/config.toml, ~/.twilio-cli/, ~/.config/netlify/config.json, and ~/.config/.jira/.config.yml were all neatly harvested.
  Finally, Scavenger bypassed Multi-Factor Authentication entirely by raiding Tom's Desktop & Browser Sessions:
  • It queried Linux’s D-Bus org.freedesktop.secrets interface to read unlocked passwords straight out of GNOME Keyring (knowing that on macOS it could use security find-generic-password on permissive ACLs, and on Windows any user process could decrypt DPAPI blobs).
  • It noticed OP_SESSION_* and BW_SESSION active in the environment for 1Password and Bitwarden CLIs.
  • It dipped into ~/.config/google-chrome/Default/Cookies and Login Data (alongside Firefox, Edge, and Brave profiles) to lift active session cookies for GitHub, the AWS Console, and PyPI.
  • It even scooped up xoxc- and xoxd- tokens from ~/.config/Slack/Local Storage/leveldb/, giving it full impersonation rights in Tom’s company Slack.
  And just before leaving the local machine, Scavenger noticed Tom was a member of the docker group. Through /var/run/docker.sock, it spun up a tiny Alpine container with -v /:/host, casually reading root-owned secrets and running docker inspect to snag environment variables from every active container on the box.

  Act V: Escaping to the Cloud

  Using Tom’s stolen SSH keys and kubectl config, Scavenger hopped onto Tom’s cloud workloads to see what metadata endpoints were exposed:
  1. On an AWS EC2 instance: Scavenger hit http://169.254.169 with a PUT request and X-aws-ec2-metadata-token-ttl-seconds to clear IMDSv2, then queried /latest/meta-data/iam/security-credentials/ to discover the IAM role name and pull down temporary AccessKeyId, SecretAccessKey, and Token values.
  2. On an AWS ECS / Fargate task: It pivoted to 169.254.170.2 plus the path in $AWS_CONTAINER_CREDENTIALS_RELATIVE_URI for the task role credentials.
  3. On a Google Cloud (GCE / GKE) node: It sent a GET to 169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token with Metadata-Flavor: Google for a fresh OAuth2 bearer token, and checked /computeMetadata/v1/instance/attributes/startup-script for leftover bootstrap secrets.
  4. On Microsoft Azure: It queried 169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://azure.com with Metadata: true to walk away with a Managed Identity token.
  5. On a DigitalOcean Droplet: No headers were even needed—169.254.169.254/metadata/v1.json laid bare droplet metadata, SSH keys, and user-data scripts.
  6. On Oracle Cloud (OCI): It queried 169.254.169.254/opc/v2/instance/ with Authorization: Bearer Oracle (noting that older v1 setups didn't even ask for the header at /opc/v1/instance/).
  7. On Alibaba Cloud: It queried 100.100.100.200/latest/meta-data/ram/security-credentials/ to grab the RAM role name and fetch STS credentials.
  8. Inside a Kubernetes Pod: No network call was required at all. Because Tom hadn't configured automountServiceAccountToken: false on his Pod or ServiceAccount, the kubelet had helpfully mounted the ServiceAccount's JWT right at /var/run/secrets/kubernetes.io/serviceaccount/token.

  Epilogue

  The next morning, Tom sipped his coffee and noticed his JSON formatter had formatted his JSON in record time. He also noticed 400 new GPU instances mining cryptocurrency in us-east-1, three malicious packages published under his PyPI and npm accounts, and a Slack message from "himself" asking the CEO for wire transfer approvals.
  Tom sighed, opened a terminal, and finally read the Kubernetes documentation page sitting open in his browser—starting with automountServiceAccountToken: false.
  Would you like to turn this checklist into an actionable hardening guide (such as configuring OS keyrings, locking down Kubernetes ServiceAccounts, and auditing local files) or a defensive scanning script to check your own environment for exposed paths?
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
      .replaceAll("[^a-zA-Z0-9.,;:!?'-]+", " ")
      .trim()
      .split("\\s+");
    Set<String> slugWords = new LinkedHashSet<>();

    for (int i = 0; i < words.length - 2; i++) {
      String key = words[i] + " " + words[i + 1];
      String next = words[i + 2];
      chain.computeIfAbsent(key, k -> new ArrayList<>()).add(next);

      if (Character.isUpperCase(words[i].charAt(0))) {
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
