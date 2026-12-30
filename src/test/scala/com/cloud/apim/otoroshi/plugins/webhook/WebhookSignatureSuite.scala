package otoroshi_plugins.com.cloud.apim.otoroshi.plugins.webhook

import org.apache.pekko.util.ByteString
import play.api.libs.json.{JsObject, Json}

class WebhookSignatureSuite extends munit.FunSuite {

  private def read(config: JsObject): Option[WebhookValidatorConfig] = WebhookValidatorConfig.format.reads(config).asOpt

  // what the engine does before it calls a plugin
  private def onRoute(config: JsObject): WebhookValidatorConfig =
    read(WebhookValidatorConfig.default.json.as[JsObject] ++ config).get

  test("the signature is the one of the documentation of GitHub") {
    val config = onRoute(Json.obj("secret" -> "It's a Secret to Everybody"))
    assertEquals(
      WebhookSignature.compute(config, ByteString("Hello, World!"), ""),
      "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
    )
  }

  test("the prefix is the one of the algorithm, unless the route has its own") {
    assertEquals(onRoute(Json.obj()).effectivePrefix, "sha256=")
    assertEquals(onRoute(Json.obj("algorithm" -> "HmacSHA512")).effectivePrefix, "sha512=")
    assertEquals(onRoute(Json.obj("algorithm" -> "HmacSHA1")).effectivePrefix, "sha1=")
    assertEquals(onRoute(Json.obj("algorithm" -> "HmacSHA512", "prefix" -> "v0=")).effectivePrefix, "v0=")
    assertEquals(onRoute(Json.obj("algorithm" -> "HmacSHA512", "prefix" -> "")).effectivePrefix, "")
  }

  test("every signature of the header is found") {
    assertEquals(WebhookSignature.received("t=1,v1=aaa,v1=bbb,v0=ccc", "v1=([^,]+)"), Seq("aaa", "bbb"))
    assertEquals(WebhookSignature.received("t=1,v1=aaa", "v1=[^,]+"), Seq("v1=aaa"))
    assertEquals(WebhookSignature.received("sha256=aaa", ""), Seq("sha256=aaa"))
    assertEquals(WebhookSignature.received("sha256=aaa", "v1=([^,]+)"), Seq("sha256=aaa"))
  }

  test("the body is signed as it came, whatever the template is") {
    val body = ByteString(Array[Byte](0xff.toByte, 0xfe.toByte, 0x00)) ++ ByteString("{timestamp}")
    assertEquals(WebhookSignature.payload("", body, "7"), body)
    assertEquals(WebhookSignature.payload("{body}", body, "7"), body)
    assertEquals(WebhookSignature.payload("v0:{timestamp}:{body}", body, "7"), ByteString("v0:7:") ++ body)
    assertEquals(WebhookSignature.payload("{body}.{timestamp}", body, "7"), body ++ ByteString(".7"))
    assertEquals(WebhookSignature.payload("{timestamp}", body, "7"), ByteString("7"))
  }

  test("a configuration that cannot work is not read") {
    assert(read(Json.obj("algorithm" -> "HmacNope")).isEmpty)
    assert(read(Json.obj("signature_extraction_regex" -> "([")).isEmpty)
    assert(read(Json.obj("timestamp_extraction_regex" -> "([")).isEmpty)
    assert(read(WebhookValidatorConfig.default.json.as[JsObject]).contains(WebhookValidatorConfig.default))
  }
}
