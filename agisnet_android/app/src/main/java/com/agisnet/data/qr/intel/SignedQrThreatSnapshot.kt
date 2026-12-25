package com.agisnet.data.qr.intel

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.Base64
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature

@Serializable
data class SignedQrThreatSnapshotEnvelope(
    val payloadBase64: String,
    val signatureBase64: String,
)

@Serializable
data class QrThreatSnapshotPayload(
    val schemaVersion: Int = 1,
    val databaseVersion: Long,
    val sourceId: String,
    val generatedAtMillis: Long,
    val expiresAtMillis: Long,
    val canonicalUrlSha256: List<String>,
)

data class VerifiedQrThreatSnapshot(val payload: QrThreatSnapshotPayload)

class InvalidQrThreatSnapshot(message: String) : IllegalArgumentException(message)

/** Verifies the exact signed payload bytes before parsing or accepting any indicators. */
class SignedQrThreatSnapshotVerifier(
    private val trustedPublicKey: PublicKey,
    private val json: Json = Json { ignoreUnknownKeys = false },
) {
    fun verify(envelopeBytes: ByteArray): VerifiedQrThreatSnapshot {
        if (envelopeBytes.isEmpty() || envelopeBytes.size > MAX_ENVELOPE_BYTES) {
            throw InvalidQrThreatSnapshot("snapshot_size_invalid")
        }
        val envelope = runCatching {
            json.decodeFromString<SignedQrThreatSnapshotEnvelope>(envelopeBytes.decodeToString())
        }.getOrElse { throw InvalidQrThreatSnapshot("snapshot_envelope_invalid") }
        val payloadBytes = decodeBase64(envelope.payloadBase64, "snapshot_payload_invalid")
        val signatureBytes = decodeBase64(envelope.signatureBase64, "snapshot_signature_invalid")
        val verifier = Signature.getInstance(SIGNATURE_ALGORITHM)
        verifier.initVerify(trustedPublicKey)
        verifier.update(payloadBytes)
        if (!verifier.verify(signatureBytes)) throw InvalidQrThreatSnapshot("snapshot_signature_invalid")
        val payload = runCatching {
            json.decodeFromString<QrThreatSnapshotPayload>(payloadBytes.decodeToString())
        }.getOrElse { throw InvalidQrThreatSnapshot("snapshot_payload_invalid") }
        validatePayload(payload)
        return VerifiedQrThreatSnapshot(payload)
    }

    private fun validatePayload(payload: QrThreatSnapshotPayload) {
        if (payload.schemaVersion != 1 || payload.databaseVersion < 1L) {
            throw InvalidQrThreatSnapshot("snapshot_version_invalid")
        }
        if (!SOURCE_ID.matches(payload.sourceId)) throw InvalidQrThreatSnapshot("snapshot_source_invalid")
        if (payload.generatedAtMillis <= 0L || payload.expiresAtMillis <= payload.generatedAtMillis ||
            payload.expiresAtMillis - payload.generatedAtMillis > MAX_SNAPSHOT_VALIDITY_MILLIS
        ) {
            throw InvalidQrThreatSnapshot("snapshot_time_invalid")
        }
        if (payload.canonicalUrlSha256.size > MAX_INDICATORS ||
            payload.canonicalUrlSha256.any { !SHA256_HEX.matches(it) } ||
            payload.canonicalUrlSha256.toSet().size != payload.canonicalUrlSha256.size
        ) {
            throw InvalidQrThreatSnapshot("snapshot_indicators_invalid")
        }
    }

    private fun decodeBase64(value: String, errorCode: String): ByteArray =
        runCatching { Base64.getDecoder().decode(value) }
            .getOrElse { throw InvalidQrThreatSnapshot(errorCode) }

    companion object {
        const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
        const val MAX_ENVELOPE_BYTES = 32 * 1024 * 1024
        const val MAX_INDICATORS = 500_000
        const val MAX_SNAPSHOT_VALIDITY_MILLIS = 30L * 24 * 60 * 60 * 1000
        private val SOURCE_ID = Regex("^[a-z0-9][a-z0-9._-]{0,63}$")
        private val SHA256_HEX = Regex("^[0-9a-f]{64}$")

        fun sha256Hex(canonicalUrl: String): String = MessageDigest.getInstance("SHA-256")
            .digest(canonicalUrl.toByteArray(Charsets.UTF_8))
            .joinToString("") { byte -> "%02x".format(byte) }
    }
}
