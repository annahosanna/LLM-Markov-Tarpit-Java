package io.honeypot;

import io.vertx.core.Handler;
import io.vertx.ext.web.RoutingContext;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class PowGateHandler implements Handler<RoutingContext> {

  private final TarpitConfig config;

  public PowGateHandler(TarpitConfig config) {
    this.config = config;
  }

  @Override
  public void handle(RoutingContext ctx) {
    String path = ctx.normalizedPath();
    if ("/_health".equals(path)) {
      ctx.response().setStatusCode(200).end("ok");
      return;
    }

    String clientIp = extractClientIp(ctx);
    int difficulty = getDifficulty(path);
    String nonce = ctx.request().getParam("pow_nonce");
    long currentBucket = Instant.now().getEpochSecond() / 300L;

    for (long bucket : new long[] { currentBucket, currentBucket - 1 }) {
      String challenge = computeChallenge(clientIp, path, bucket);
      if (verifyPow(challenge, nonce, difficulty)) {
        ctx.next();
        return;
      }
    }

    String activeChallenge = computeChallenge(clientIp, path, currentBucket);
    ctx
      .response()
      .putHeader("Content-Type", "text/html; charset=utf-8")
      .putHeader("Cache-Control", "no-store")
      .setStatusCode(200)
      .end(renderChallengePage(activeChallenge, difficulty));
  }

  private String extractClientIp(RoutingContext ctx) {
    String xff = ctx.request().getHeader("X-Forwarded-For");
    if (xff != null && !xff.isBlank()) {
      return xff.split(",")[0].trim();
    }
    return ctx.request().remoteAddress() != null
      ? ctx.request().remoteAddress().host()
      : "0.0.0.0";
  }

  private int getDifficulty(String path) {
    long depth = Arrays.stream(path.split("/"))
      .filter(seg -> !seg.isBlank())
      .count();
    return (int) Math.min(
      config.baseDifficulty() + depth / 3,
      config.maxDifficulty()
    );
  }

  private String computeChallenge(
    String clientIp,
    String path,
    long timeBucket
  ) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(config.secretKey(), "HmacSHA256"));
      byte[] digest = mac.doFinal(
        (clientIp + ":" + path + ":" + timeBucket).getBytes(
          StandardCharsets.UTF_8
        )
      );
      return HexFormat.of().formatHex(digest).substring(0, 24);
    } catch (Exception e) {
      throw new IllegalStateException("HMAC calculation failed", e);
    }
  }

  private boolean verifyPow(String challenge, String nonce, int difficulty) {
    if (nonce == null || nonce.isBlank() || nonce.length() > 32) {
      return false;
    }
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      byte[] hash = md.digest(
        (challenge + ":" + nonce).getBytes(StandardCharsets.UTF_8)
      );
      String hex = HexFormat.of().formatHex(hash);
      for (int i = 0; i < difficulty; i++) {
        if (hex.charAt(i) != '0') {
          return false;
        }
      }
      return true;
    } catch (Exception e) {
      return false;
    }
  }

  private String renderChallengePage(String challenge, int difficulty) {
    String prefix = "0".repeat(difficulty);
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <title>Verifying Request Integrity...</title>
    </head>
    <body>
      <p>Verifying client computation budget (difficulty: %d)...</p>
      <script>
        (async () => {
          const challenge = "%s";
          const prefix = "%s";
          const encoder = new TextEncoder();
          let nonce = 0;
          while (true) {
            const data = encoder.encode(challenge + ":" + nonce);
            const hashBuf = await crypto.subtle.digest("SHA-256", data);
            const hashHex = Array.from(new Uint8Array(hashBuf))
              .map(b => b.toString(16).padStart(2, "0"))
              .join("");
            if (hashHex.startsWith(prefix)) {
              const url = new URL(window.location.href);
              url.searchParams.set("pow_nonce", nonce.toString());
              window.location.replace(url.toString());
              break;
            }
            nonce++;
          }
        })();
      </script>
    </body>
    </html>
    """.formatted(difficulty, challenge, prefix);
  }
}
