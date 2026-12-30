package otoroshi_plugins.com.cloud.apim.otoroshi.plugins.webhook

import org.apache.pekko.stream.Materializer
import org.apache.pekko.stream.scaladsl.Source
import org.apache.pekko.util.ByteString
import otoroshi.env.Env
import otoroshi.next.plugins.api.*
import otoroshi.utils.syntax.implicits.*
import play.api.Logger
import play.api.libs.json.*
import play.api.mvc.{Result, Results}

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.regex.Pattern
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import scala.concurrent.{ExecutionContext, Future}
import scala.util.{Failure, Success, Try}

extension (bytes: Array[Byte]) {
  private def hex: String = bytes.map(b => f"${b & 0xff}%02x").mkString
}

extension (self: String) {
  // constant-time comparison to prevent timing-attack side channels
  private def constantTimeEquals(other: String): Boolean =
    MessageDigest.isEqual(self.getBytes(StandardCharsets.UTF_8), other.getBytes(StandardCharsets.UTF_8))
}

case class WebhookValidatorConfig(
  secret: String                   = "",
  signatureHeader: String          = "X-Hub-Signature-256",
  algorithm: String                = "HmacSHA256",
  prefix: Option[String]           = None,
  signingPayloadTemplate: String   = "{body}",
  timestampHeader: String          = "",
  timestampExtractionRegex: String = "",
  signatureExtractionRegex: String = "",
  timestampTolerance: Long         = 0L,
) extends NgPluginConfig {
  def json: JsValue = WebhookValidatorConfig.format.writes(this)
  def effectivePrefix: String = prefix.getOrElse(WebhookValidatorConfig.defaultPrefix(algorithm))
}

object WebhookValidatorConfig {
  val default: WebhookValidatorConfig = WebhookValidatorConfig()
  given format: Format[WebhookValidatorConfig] = new Format[WebhookValidatorConfig] {
    override def writes(o: WebhookValidatorConfig): JsValue = Json.obj(
      "secret"                    -> o.secret,
      "signature_header"          -> o.signatureHeader,
      "algorithm"                 -> o.algorithm,
      "signing_payload_template"  -> o.signingPayloadTemplate,
      "timestamp_header"          -> o.timestampHeader,
      "timestamp_extraction_regex"-> o.timestampExtractionRegex,
      "timestamp_tolerance"       -> o.timestampTolerance,
      "signature_extraction_regex"-> o.signatureExtractionRegex,
    ) ++ o.prefix.map(prefix => Json.obj("prefix" -> prefix)).getOrElse(Json.obj()) // the engine completes the config of a route with the default one, which must not bring a prefix
    override def reads(json: JsValue): JsResult[WebhookValidatorConfig] = Try {
      val config = WebhookValidatorConfig(
        secret                   = json.select("secret").asOpt[String].getOrElse(""),
        signatureHeader          = json.select("signature_header").asOpt[String].getOrElse("X-Hub-Signature-256"),
        algorithm                = json.select("algorithm").asOpt[String].getOrElse("HmacSHA256"),
        prefix                   = json.select("prefix").asOpt[String],
        signingPayloadTemplate   = json.select("signing_payload_template").asOpt[String].getOrElse("{body}"),
        timestampHeader          = json.select("timestamp_header").asOpt[String].getOrElse(""),
        timestampExtractionRegex = json.select("timestamp_extraction_regex").asOpt[String].getOrElse(""),
        signatureExtractionRegex = json.select("signature_extraction_regex").asOpt[String].getOrElse(""),
        timestampTolerance       = json.select("timestamp_tolerance").asOpt[JsValue].map(readSeconds).getOrElse(0L),
      )
      // an algorithm that does not exist or a wrong regex: known here rather than at each call
      Mac.getInstance(config.algorithm)
      Seq(config.timestampExtractionRegex, config.signatureExtractionRegex).foreach(_.r)
      config
    } match {
      case Failure(e) => JsError(e.getMessage)
      case Success(e) => JsSuccess(e)
    }
  }

  // a number, or a string that has one when it comes from an expression. Anything else makes the config unreadable
  private def readSeconds(json: JsValue): Long = json match {
    case JsNumber(value)                  => value.toLongExact
    case JsString(value) if value.isBlank => 0L
    case JsString(value)                  => value.trim.toLong
    case JsNull                           => 0L
    case value                            => throw new IllegalArgumentException(s"'$value' is not a number of seconds")
  }

  def defaultPrefix(algorithm: String): String = algorithm.toLowerCase match {
    case a if a.contains("sha512") => "sha512="
    case a if a.contains("sha384") => "sha384="
    case a if a.contains("sha256") => "sha256="
    case a if a.contains("sha1")   => "sha1="
    case a if a.contains("md5")    => "md5="
    case _                         => "sha256="
  }

  val configFlow: Seq[String] = Seq(
    "secret", "signature_header", "algorithm", "prefix",
    "signing_payload_template", "timestamp_header",
    "timestamp_extraction_regex", "timestamp_tolerance",
    "signature_extraction_regex",
  )
  val configSchema: Option[JsObject] = Some(Json.obj(
    "secret"           -> Json.obj("type" -> "password", "label" -> "Webhook Secret"),
    "signature_header" -> Json.obj("type" -> "string",   "label" -> "Signature Header"),
    "algorithm"        -> Json.obj(
      "type"   -> "select",
      "label"  -> "HMAC Algorithm",
      "props"  -> Json.obj(
        "options" -> Json.arr(
          Json.obj("label" -> "HMAC-SHA256", "value" -> "HmacSHA256"),
          Json.obj("label" -> "HMAC-SHA512", "value" -> "HmacSHA512"),
          Json.obj("label" -> "HMAC-SHA384", "value" -> "HmacSHA384"),
          Json.obj("label" -> "HMAC-SHA1",   "value" -> "HmacSHA1"),
        ),
      ),
    ),
    "prefix"                     -> Json.obj("type" -> "string", "label" -> "Signature Prefix (the one of the algorithm when not set, e.g. sha256=)"),
    "signing_payload_template"   -> Json.obj("type" -> "string", "label" -> "Signing Payload Template (use {body} and {timestamp})"),
    "timestamp_header"           -> Json.obj("type" -> "string", "label" -> "Timestamp Header (e.g. X-Slack-Request-Timestamp)"),
    "timestamp_extraction_regex" -> Json.obj("type" -> "string", "label" -> "Regex to extract timestamp from signature header (e.g. t=([^,]+))"),
    "timestamp_tolerance"        -> Json.obj(
      "type"  -> "number",
      "label" -> "Timestamp Tolerance (e.g. 300, 0 to accept a webhook whatever its age)",
      "props" -> Json.obj("suffix" -> "seconds"),
    ),
    "signature_extraction_regex" -> Json.obj("type" -> "string", "label" -> "Regex to extract signature from signature header (e.g. v1=([^,]+))"),
  ))
}

object WebhookSignature {

  /** The signatures of the header: a provider sends several of them while a secret is being replaced (Stripe does). */
  def received(header: String, extractionRegex: String): Seq[String] =
    if (extractionRegex.isEmpty) Seq(header)
    else {
      val found = extractionRegex.r.findAllMatchIn(header).map(m => if (m.groupCount > 0) m.group(1) else m.matched).filter(_ != null).toSeq
      if (found.isEmpty) Seq(header) else found
    }

  /** What the provider signed, with the bytes of the body as they came: they are not always UTF-8. */
  def payload(template: String, body: ByteString, timestamp: String): ByteString =
    if (template.isEmpty) body
    else
      template
        .split(Pattern.quote("{body}"), -1)
        .map(text => ByteString(text.replace("{timestamp}", timestamp), StandardCharsets.UTF_8))
        .reduceLeft((before, after) => before ++ body ++ after)

  def compute(config: WebhookValidatorConfig, body: ByteString, timestamp: String): String = {
    val mac = Mac.getInstance(config.algorithm)
    mac.init(new SecretKeySpec(config.secret.getBytes(StandardCharsets.UTF_8), config.algorithm))
    config.effectivePrefix + mac.doFinal(payload(config.signingPayloadTemplate, body, timestamp).toArray).hex
  }
}

object WebhookTimestamp {

  // some providers send milliseconds: until the year 5138, a timestamp in seconds has fewer digits than that
  private val firstMillis = 100000000000L

  private def toMillis(timestamp: String): Option[Long] =
    Some(timestamp.trim)
      .filter(value => value.nonEmpty && value.forall(c => c >= '0' && c <= '9'))
      .flatMap(_.toLongOption)
      .map(value => if (value < firstMillis) value * 1000L else value)

  /**
   * Tells why a webhook is too far from now, before or after, so that who has seen one cannot send it again later.
   *
   * @param timestamp what the provider sent, in seconds or in milliseconds since 1970
   * @param signed whether the timestamp is part of what is signed: it proves nothing otherwise
   * @param tolerance in seconds, 0 for no check
   * @param now in milliseconds
   */
  def error(timestamp: String, signed: Boolean, tolerance: Long, now: Long): Option[String] =
    if (tolerance <= 0L) None
    else if (!signed) Some("missing timestamp")
    else
      toMillis(timestamp) match {
        case None                                                           => Some("invalid timestamp")
        case Some(sent) if Math.abs(now - sent).toDouble / 1000 > tolerance => Some("timestamp out of tolerance")
        case Some(_)                                                        => None
      }
}

class WebhookPayloadValidator extends NgRequestTransformer {

  private val logger = Logger("otoroshi-cloud-apim-webhook-payload-validator")

  override def steps: Seq[NgStep]                          = Seq(NgStep.TransformRequest)
  override def categories: Seq[NgPluginCategory]           = Seq(NgPluginCategory.AccessControl, NgPluginCategory.Custom("Cloud APIM"))
  override def visibility: NgPluginVisibility              = NgPluginVisibility.NgUserLand
  override def multiInstance: Boolean                      = true
  override def core: Boolean                               = false
  override def name: String                                = "Cloud APIM - Webhook Payload Validator"
  override def description: Option[String]                 = Some("This plugin validates webhook payloads by verifying an HMAC signature. The header name, algorithm, prefix and signing payload template are all configurable.")
  override def defaultConfigObject: Option[NgPluginConfig] = Some(WebhookValidatorConfig.default)
  override def noJsForm: Boolean                           = true
  override def configFlow: Seq[String]                     = WebhookValidatorConfig.configFlow
  override def configSchema: Option[JsObject]              = WebhookValidatorConfig.configSchema

  override def isTransformRequestAsync: Boolean            = true
  override def usesCallbacks: Boolean                      = false
  override def transformsRequest: Boolean                  = true
  override def transformsResponse: Boolean                 = false
  override def transformsError: Boolean                    = false

  override def start(env: Env): Future[Unit] = {
    env.logger.info("[Cloud APIM] the 'Webhook Validator' plugin is available !")
    ().vfuture
  }

  override def transformRequest(ctx: NgTransformerRequestContext)(using env: Env, ec: ExecutionContext, mat: Materializer): Future[Either[Result, NgPluginHttpRequest]] = {
    val readConfig = ctx.cachedConfig(internalName)(WebhookValidatorConfig.format)
    val config     = readConfig.getOrElse(WebhookValidatorConfig.default)
    if (readConfig.isEmpty) {
      val reason = WebhookValidatorConfig.format.reads(ctx.config).fold(_.flatMap(_._2).flatMap(_.messages).mkString(", "), _ => "--")
      logger.error(s"[Webhook Validator] invalid configuration, rejecting request: $reason")
      Left(Results.Unauthorized(Json.obj("error" -> "invalid webhook configuration"))).vfuture
    } else if (config.secret.isEmpty) {
      logger.warn("[Webhook Validator] no secret configured, rejecting request")
      Left(Results.Unauthorized(Json.obj("error" -> "webhook secret not configured"))).vfuture
    } else {
      ctx.request.headers.get(config.signatureHeader) match {
        case None =>
          if (logger.isDebugEnabled) logger.debug(s"[Webhook Validator] missing ${config.signatureHeader} header")
          Left(Results.Unauthorized(Json.obj("error" -> s"missing ${config.signatureHeader} header"))).vfuture
        case Some(rawSignatureHeader) =>
          // Extract actual signature values from the header (e.g. Stripe: "t=...,v1=<sig>")
          val receivedSignatures: Seq[String] = WebhookSignature.received(rawSignatureHeader, config.signatureExtractionRegex)

          // Resolve timestamp when the template needs it
          val needsTimestamp = config.signingPayloadTemplate.contains("{timestamp}")
          val timestampOpt: Option[String] =
            if (!needsTimestamp) Some("")
            else if (config.timestampHeader.nonEmpty)
              ctx.request.headers.get(config.timestampHeader)
            else if (config.timestampExtractionRegex.nonEmpty)
              config.timestampExtractionRegex.r.findFirstMatchIn(rawSignatureHeader).map(_.group(1))
            else Some("")

          // before the body is read: an old webhook costs nothing
          val timestampError: Option[String] = timestampOpt.flatMap { timestamp =>
            WebhookTimestamp.error(timestamp, needsTimestamp, config.timestampTolerance, System.currentTimeMillis())
          }

          timestampOpt match {
            case None =>
              val source = if (config.timestampHeader.nonEmpty) s"header '${config.timestampHeader}'" else s"signature header via regex '${config.timestampExtractionRegex}'"
              if (logger.isDebugEnabled) logger.debug(s"[Webhook Validator] missing timestamp from $source")
              Left(Results.Unauthorized(Json.obj("error" -> s"missing timestamp"))).vfuture
            case Some(_) if timestampError.isDefined =>
              val error = timestampError.getOrElse("invalid timestamp")
              val hint  = if (needsTimestamp) "" else ": 'timestamp_tolerance' needs {timestamp} in 'signing_payload_template'"
              logger.warn(s"[Webhook Validator] rejecting request, $error$hint")
              Left(Results.Unauthorized(Json.obj("error" -> error))).vfuture
            case Some(timestamp) =>
              ctx.otoroshiRequest.body.runFold(ByteString.empty)(_ ++ _).map { bodyBytes =>
                val expectedSignature = WebhookSignature.compute(config, bodyBytes, timestamp)

                if (logger.isDebugEnabled) {
                  logger.debug(s"[Webhook Validator] expected : $expectedSignature")
                  logger.debug(s"[Webhook Validator] received : ${receivedSignatures.mkString(", ")}")
                }

                if (receivedSignatures.exists(expectedSignature.constantTimeEquals)) {
                  // Re-emit the already-consumed body so downstream plugins / the backend still see it
                  Right(ctx.otoroshiRequest.copy(body = Source.single(bodyBytes)))
                } else {
                  logger.warn(s"[Webhook Validator] invalid signature for header ${config.signatureHeader}")
                  Left(Results.Unauthorized(Json.obj("error" -> "invalid signature")))
                }
              }
          }
      }
    }
  }
}
