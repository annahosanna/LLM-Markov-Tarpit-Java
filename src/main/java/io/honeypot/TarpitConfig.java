package io.honeypot;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

public record TarpitConfig(
  int port,
  int baseDifficulty,
  int maxDifficulty,
  byte[] secretKey,
  String corpusPath
) {
  public static TarpitConfig fromEnv() {
    int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
    int baseDiff = Integer.parseInt(
      System.getenv().getOrDefault("POW_DIFFICULTY", "2")
    );
    int maxDiff = Integer.parseInt(
      System.getenv().getOrDefault("POW_MAX_DIFFICULTY", "4")
    );
    String corpusPath = System.getenv().getOrDefault("CORPUS_PATH", "");

    String envSecret = System.getenv("POW_SECRET");
    byte[] secret;
    if (envSecret != null && !envSecret.isBlank()) {
      secret = envSecret.getBytes(StandardCharsets.UTF_8);
    } else {
      secret = new byte[32];
      new SecureRandom().nextBytes(secret);
    }

    return new TarpitConfig(port, baseDiff, maxDiff, secret, corpusPath);
  }
}
