package io.honeypot;

import io.vertx.core.AbstractVerticle;
import io.vertx.core.Promise;
import io.vertx.ext.web.Router;

public class NepenthesVerticle extends AbstractVerticle {

  private final TarpitConfig config;

  public NepenthesVerticle(TarpitConfig config) {
    this.config = config;
  }

  @Override
  public void start(Promise<Void> startPromise) throws Exception {
    MarkovGenerator generator = new MarkovGenerator(config.corpusPath());

    Router router = Router.router(vertx);
    router.route().handler(new PowGateHandler(config));
    router.get("/*").handler(ctx -> {
      String html = generator.renderPage(ctx.normalizedPath());
      ctx
        .response()
        .putHeader("Content-Type", "text/html; charset=utf-8")
        .setStatusCode(200)
        .end(html);
    });

    vertx
      .createHttpServer()
      .requestHandler(router)
      .listen(config.port())
      .onSuccess(server -> {
        System.out.println(
          "Vert.x Nepenthes + PoW tarpit listening on port " +
            server.actualPort()
        );
        startPromise.complete();
      })
      .onFailure(startPromise::fail);
  }
}
