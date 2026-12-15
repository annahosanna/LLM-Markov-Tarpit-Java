package io.honeypot;

import io.vertx.core.Vertx;

public class Main {

  public static void main(String[] args) {
    TarpitConfig config = TarpitConfig.fromEnv();
    Vertx.vertx().deployVerticle(new NepenthesVerticle(config));
  }
}
