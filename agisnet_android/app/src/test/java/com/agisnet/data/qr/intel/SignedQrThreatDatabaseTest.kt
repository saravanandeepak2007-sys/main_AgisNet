package com.agisnet.data.qr.intel

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import com.agisnet.data.qr.QrThreatMatchType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64

class SignedQrThreatDatabaseTest {
    private val now = 1_800_000_000_000L
    private val json = Json

    @Test
    fun acceptsSignedSnapshotAndLookupReturnsSourceAndTimestamp() = runTest {
        val keys = keyPair()
        val url = "https://synthetic.example/phish"
        val store = store(keys, now)
        val result = store.updateFrom(Source("synthetic-feed", signedSnapshot(keys, payload(1, now, listOf(url)))))

        assertEquals(QrThreatDatabaseUpdateResult.Updated(1, 1), result)
        val lookup = store.lookupCanonicalUrl(url)
        assertTrue(lookup is QrLocalThreatLookup.Match)
        assertEquals("synthetic-feed", (lookup as QrLocalThreatLookup.Match).result.source)
        assertEquals(now, lookup.result.updatedAtMillis)
    }

    @Test
    fun normalizedExactUrlMatchWinsOverDomainMatch() = runTest {
        val keys = keyPair()
        val store = store(keys, now)
        val exactKey = "url:https://synthetic.example/path?item=1"
        val domainKey = "domain:synthetic.example"
        store.updateFrom(Source("synthetic-feed", signedSnapshot(keys, payloadIndicators(1, now, listOf(exactKey, domainKey)))))

        val lookup = store.lookupUrl("HTTPS://SYNTHETIC.EXAMPLE:443/a/../path?item=1#view")
        assertTrue(lookup is QrLocalThreatLookup.Match)
        assertEquals(QrThreatMatchType.EXACT_URL, (lookup as QrLocalThreatLookup.Match).result.matchType)
    }

    @Test
    fun domainMatchCoversHostnamePathsButNotSubdomains() = runTest {
        val keys = keyPair()
        val store = store(keys, now)
        store.updateFrom(Source("synthetic-feed", signedSnapshot(keys, payloadIndicators(1, now, listOf("domain:synthetic.example")))))

        val sameHost = store.lookupUrl("http://synthetic.example/another/path")
        val subdomain = store.lookupUrl("https://login.synthetic.example/")
        assertTrue(sameHost is QrLocalThreatLookup.Match)
        assertEquals(QrThreatMatchType.DOMAIN, (sameHost as QrLocalThreatLookup.Match).result.matchType)
        assertEquals(QrLocalThreatLookup.NoMatch, subdomain)
    }

    @Test
    fun invalidSignatureCannotReplaceValidSnapshot() = runTest {
        val trusted = keyPair()
        val other = keyPair()
        val store = store(trusted, now)
        store.updateFrom(Source("synthetic-feed", signedSnapshot(trusted, payload(1, now, listOf("https://synthetic.example/kept")))))

        val invalid = signedSnapshot(other, payload(2, now, listOf("https://synthetic.example/attacker")))
        assertEquals(
            "snapshot_signature_invalid",
            (store.updateFrom(Source("synthetic-feed", invalid)) as QrThreatDatabaseUpdateResult.Rejected).code,
        )
        assertTrue(store.lookupUrl("https://synthetic.example/kept") is QrLocalThreatLookup.Match)
    }

    @Test
    fun rejectsTamperedPayloadAndPreservesLastKnownGoodSnapshot() = runTest {
        val keys = keyPair()
        val store = store(keys, now)
        val good = signedSnapshot(keys, payload(1, now, listOf("https://synthetic.example/known-bad")))
        assertTrue(store.updateFrom(Source("synthetic-feed", good)) is QrThreatDatabaseUpdateResult.Updated)
        val outer = json.decodeFromString<SignedQrThreatSnapshotEnvelope>(good.decodeToString())
        val unsigned = Base64.getDecoder().decode(outer.payloadBase64).also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        val tampered = json.encodeToString(
            outer.copy(payloadBase64 = Base64.getEncoder().encodeToString(unsigned)),
        ).toByteArray(Charsets.UTF_8)

        assertTrue(store.updateFrom(Source("synthetic-feed", tampered)) is QrThreatDatabaseUpdateResult.Rejected)
        assertTrue(store.lookupCanonicalUrl("https://synthetic.example/known-bad") is QrLocalThreatLookup.Match)
    }

    @Test
    fun rejectsReplayExpiredFutureAndUnapprovedSources() = runTest {
        val keys = keyPair()
        val store = store(keys, now)
        val v1 = signedSnapshot(keys, payload(1, now, emptyList()))
        assertTrue(store.updateFrom(Source("synthetic-feed", v1)) is QrThreatDatabaseUpdateResult.Updated)
        assertEquals("snapshot_version_replay", (store.updateFrom(Source("synthetic-feed", v1)) as QrThreatDatabaseUpdateResult.Rejected).code)
        assertEquals("source_not_authorized", (store.updateFrom(Source("other-feed", v1)) as QrThreatDatabaseUpdateResult.Rejected).code)
        assertEquals("snapshot_expired_or_future", (store.updateFrom(Source("synthetic-feed", signedSnapshot(keys, payload(2, now - DAY, emptyList(), expiry = now)))) as QrThreatDatabaseUpdateResult.Rejected).code)
        assertEquals("snapshot_expired_or_future", (store.updateFrom(Source("synthetic-feed", signedSnapshot(keys, payload(2, now + DAY, emptyList())))) as QrThreatDatabaseUpdateResult.Rejected).code)
    }

    @Test
    fun databaseFailureKeepsPreviousMetadataAndEntries() = runTest {
        val keys = keyPair()
        val dao = MemoryDao()
        val store = QrThreatDatabaseStore(dao, SignedQrThreatSnapshotVerifier(keys.public), "synthetic-feed") { now }
        assertTrue(store.updateFrom(Source("synthetic-feed", signedSnapshot(keys, payload(1, now, listOf("https://synthetic.example/old"))))) is QrThreatDatabaseUpdateResult.Updated)
        dao.failNextWrite = true

        assertTrue(store.updateFrom(Source("synthetic-feed", signedSnapshot(keys, payload(2, now, listOf("https://synthetic.example/new"))))) is QrThreatDatabaseUpdateResult.Rejected)
        assertTrue(store.lookupCanonicalUrl("https://synthetic.example/old") is QrLocalThreatLookup.Match)
        assertFalse(store.lookupCanonicalUrl("https://synthetic.example/new") is QrLocalThreatLookup.Match)
        assertEquals(1L, dao.metadata()?.databaseVersion)
    }

    @Test
    fun sourceDownloadFailureDoesNotChangeInstalledDatabase() = runTest {
        val keys = keyPair()
        val store = store(keys, now)
        store.updateFrom(Source("synthetic-feed", signedSnapshot(keys, payload(1, now, listOf("https://synthetic.example/kept")))))
        val failedSource = object : QrThreatSnapshotSource {
            override val sourceId = "synthetic-feed"
            override suspend fun downloadSnapshot(): ByteArray = error("synthetic timeout")
        }

        assertEquals("source_unavailable", (store.updateFrom(failedSource) as QrThreatDatabaseUpdateResult.Rejected).code)
        assertTrue(store.lookupCanonicalUrl("https://synthetic.example/kept") is QrLocalThreatLookup.Match)
    }

    @Test
    fun expiredDatabaseIsUnavailableAndEmptyDatabaseNoMatchIsNotSafetyVerdict() = runTest {
        val keys = keyPair()
        var clock = now
        val dao = MemoryDao()
        val store = QrThreatDatabaseStore(dao, SignedQrThreatSnapshotVerifier(keys.public), "synthetic-feed") { clock }
        assertEquals(
            QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.MISSING),
            store.lookupCanonicalUrl("https://synthetic.example/anything"),
        )
        assertTrue(store.updateFrom(Source("synthetic-feed", signedSnapshot(keys, payload(1, now, emptyList()))) ) is QrThreatDatabaseUpdateResult.Updated)
        assertEquals(QrLocalThreatLookup.NoMatch, store.lookupCanonicalUrl("https://synthetic.example/anything"))
        clock = now + 31 * DAY
        assertEquals(
            QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.EXPIRED),
            store.lookupCanonicalUrl("https://synthetic.example/anything"),
        )
    }

    private fun store(keys: KeyPair, clock: Long) = QrThreatDatabaseStore(
        MemoryDao(), SignedQrThreatSnapshotVerifier(keys.public), "synthetic-feed", { clock },
    )

    private fun keyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()

    private fun payload(version: Long, generatedAt: Long, urls: List<String>, expiry: Long = generatedAt + DAY) =
        payloadIndicators(version, generatedAt, urls, expiry)

    private fun payloadIndicators(version: Long, generatedAt: Long, indicators: List<String>, expiry: Long = generatedAt + DAY) =
        QrThreatSnapshotPayload(
            databaseVersion = version,
            sourceId = "synthetic-feed",
            generatedAtMillis = generatedAt,
            expiresAtMillis = expiry,
            canonicalUrlSha256 = indicators.map(SignedQrThreatSnapshotVerifier::sha256Hex),
        )

    private fun signedSnapshot(keys: KeyPair, payload: QrThreatSnapshotPayload): ByteArray {
        val payloadBytes = json.encodeToString(payload).toByteArray(Charsets.UTF_8)
        val signer = Signature.getInstance(SignedQrThreatSnapshotVerifier.SIGNATURE_ALGORITHM)
        signer.initSign(keys.private)
        signer.update(payloadBytes)
        return json.encodeToString(
            SignedQrThreatSnapshotEnvelope(
                payloadBase64 = Base64.getEncoder().encodeToString(payloadBytes),
                signatureBase64 = Base64.getEncoder().encodeToString(signer.sign()),
            ),
        ).toByteArray(Charsets.UTF_8)
    }

    private class Source(
        override val sourceId: String,
        private val bytes: ByteArray,
    ) : QrThreatSnapshotSource {
        override suspend fun downloadSnapshot(): ByteArray = bytes
    }

    private class MemoryDao : QrThreatDatabaseDao {
        private var rows = emptySet<String>()
        private var meta: QrThreatDatabaseMetadataEntity? = null
        var failNextWrite = false

        override suspend fun metadata() = meta
        override suspend fun containsHash(hash: String) = hash in rows
        override suspend fun clearIndicators() { rows = emptySet() }
        override suspend fun insertIndicators(indicators: List<QrThreatIndicatorEntity>) { rows = indicators.map { it.canonicalUrlSha256 }.toSet() }
        override suspend fun setMetadata(metadata: QrThreatDatabaseMetadataEntity) { meta = metadata }
        override suspend fun replaceSnapshotIfNewer(metadata: QrThreatDatabaseMetadataEntity, indicators: List<QrThreatIndicatorEntity>): Boolean {
            if (failNextWrite) {
                failNextWrite = false
                throw IllegalStateException("synthetic database failure")
            }
            if (meta != null && metadata.databaseVersion <= meta!!.databaseVersion) return false
            rows = indicators.map { it.canonicalUrlSha256 }.toSet()
            meta = metadata
            return true
        }
    }

    private companion object { const val DAY = 24L * 60 * 60 * 1000 }
}
