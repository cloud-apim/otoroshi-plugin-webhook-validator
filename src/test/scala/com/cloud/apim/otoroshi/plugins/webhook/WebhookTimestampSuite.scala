package otoroshi_plugins.com.cloud.apim.otoroshi.plugins.webhook

import play.api.libs.json.{JsNull, JsNumber, JsString, JsValue, Json}

class WebhookTimestampSuite extends munit.FunSuite {

  private val sent       = 1531420618L
  private val outOfRange = Some("timestamp out of tolerance")

  private def error(timestamp: String, tolerance: Long, secondsLater: Long, signed: Boolean = true): Option[String] =
    WebhookTimestamp.error(timestamp, signed, tolerance, (sent + secondsLater) * 1000L)

  private def toleranceOf(value: JsValue): Option[Long] =
    WebhookValidatorConfig.format.reads(Json.obj("secret" -> "secret", "timestamp_tolerance" -> value)).asOpt.map(_.timestampTolerance)

  test("a webhook is refused when it is too far from now, before or after") {
    Seq(sent.toString, (sent * 1000L).toString).foreach { timestamp =>
      assertEquals(error(timestamp, 300L, 0L), None)
      assertEquals(error(timestamp, 300L, 300L), None)
      assertEquals(error(timestamp, 300L, 301L), outOfRange)
      assertEquals(error(timestamp, 300L, -300L), None)
      assertEquals(error(timestamp, 300L, -301L), outOfRange)
    }
  }

  test("the age is not looked at without a tolerance") {
    assertEquals(error(sent.toString, 0L, 1000000L), None)
    assertEquals(error("yesterday", 0L, 0L), None)
    assertEquals(error("", 0L, 0L, signed = false), None)
  }

  test("a timestamp that is not a number is refused") {
    Seq("", "yesterday", "-5", "+5", "1531420618.5", "99999999999999999999").foreach { timestamp =>
      assertEquals(error(timestamp, 300L, 0L), Some("invalid timestamp"), timestamp)
    }
  }

  test("a timestamp that is not signed is refused") {
    assertEquals(error(sent.toString, 300L, 0L, signed = false), Some("missing timestamp"))
  }

  test("the tolerance is off by default, and kept by the config") {
    assertEquals(WebhookValidatorConfig.default.timestampTolerance, 0L)
    assertEquals(WebhookValidatorConfig.format.reads(Json.obj()).asOpt.map(_.timestampTolerance), Some(0L))
    val config = WebhookValidatorConfig(secret = "secret", timestampTolerance = 300L)
    assertEquals(WebhookValidatorConfig.format.reads(config.json).asOpt, Some(config))
  }

  test("the tolerance can be a string, when it comes from an expression") {
    assertEquals(toleranceOf(JsNumber(300)), Some(300L))
    assertEquals(toleranceOf(JsString(" 300 ")), Some(300L))
    assertEquals(toleranceOf(JsString("")), Some(0L))
    assertEquals(toleranceOf(JsNull), Some(0L))
    // a config that cannot be read refuses every webhook
    assertEquals(toleranceOf(JsString("5m")), None)
    assertEquals(toleranceOf(Json.arr(300)), None)
  }
}
