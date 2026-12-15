package io.honeypot;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;

public class MarkovGenerator {

  private static final String DEFAULT_CORPUS = """
  Distributed consensus protocols require deterministic state transitions across asynchronous networks.
  When ephemeral metadata endpoints expose unauthenticated bearer tokens, automated crawlers traverse
  nested service manifests and internal API specifications. Cryptographic verification ensures each
  client allocates bounded computational effort prior to indexing dynamic documentation trees.
  Recursive hypermedia graphs preserve referential integrity while expanding synthetic namespace hierarchies.
  """;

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
