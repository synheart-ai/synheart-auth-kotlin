package ai.synheart.auth

import ai.synheart.auth.crypto.RequestSigner
import ai.synheart.auth.crypto.SoftwareKeyManager
import ai.synheart.auth.models.DeviceAuthState
import ai.synheart.auth.models.SynheartAuthError
import ai.synheart.auth.network.AuthNetworkClient
import ai.synheart.auth.internal.ClockSkewTracker
import ai.synheart.auth.storage.StorageManager
import org.junit.jupiter.api.Test
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ExternalDeviceIdentityTest {
    private val app = "app_1"
    private val keys = SoftwareKeyManager()
    private val storage = StorageManager()
    private val auth = SynheartAuth.createForTesting(
        keys, storage, AuthNetworkClient("https://example.invalid", ClockSkewTracker()),
    )

    private fun verifies(publicPoint: ByteArray, message: ByteArray, signature: String): Boolean {
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
        val point = ECPoint(
            BigInteger(1, publicPoint.copyOfRange(1, 33)),
            BigInteger(1, publicPoint.copyOfRange(33, 65)),
        )
        val key = KeyFactory.getInstance("EC")
            .generatePublic(ECPublicKeySpec(point, params.getParameterSpec(ECParameterSpec::class.java)))
        return Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(message)
            verify(Base64.getDecoder().decode(signature))
        }
    }

    private fun registerLocally(): ByteArray {
        storage.saveDeviceId("dev_local", app)
        storage.saveState(DeviceAuthState.REGISTERED, app)
        return keys.generateKeyPair(app)
    }

    @Test
    fun `signs with the runtime's device and key`() {
        val runtimeKey = keys.generateKeyPair("dev_runtime")
        val localKey = registerLocally()
        auth.setExternalDeviceIdSource { if (it == app) "dev_runtime" else null }

        val body = "{}".toByteArray()
        val headers = auth.signRequest(app, "post", "/v1/x", body)
        val message = RequestSigner.buildMessage("post", "/v1/x", headers.timestamp, body)

        assertEquals("dev_runtime", headers.deviceId)
        assertEquals(app, headers.appId)
        assertTrue(verifies(runtimeKey, message, headers.signature))
        assertFalse(verifies(localKey, message, headers.signature))
        assertTrue(auth.isRegistered(app))
        assertEquals("dev_runtime", auth.getDeviceId(app))
    }

    @Test
    fun `a runtime record without its key is not used`() {
        val localKey = registerLocally()
        auth.setExternalDeviceIdSource { "dev_runtime" }

        val headers = auth.signRequest(app, "GET", "/v1/x")
        assertEquals("dev_local", headers.deviceId)
        assertTrue(
            verifies(localKey, RequestSigner.buildMessage("GET", "/v1/x", headers.timestamp), headers.signature),
        )
    }

    @Test
    fun `without any identity it is still not registered`() {
        auth.setExternalDeviceIdSource { null }
        assertFalse(auth.isRegistered(app))
        assertNull(auth.getDeviceId(app))
        assertFailsWith<SynheartAuthError.NotRegistered> { auth.signRequest(app, "GET", "/v1/x") }
    }

    @Test
    fun `a failing source falls back instead of throwing`() {
        registerLocally()
        auth.setExternalDeviceIdSource { error("secure storage locked") }
        assertEquals("dev_local", auth.getDeviceId(app))
    }

    @Test
    fun `reset leaves the runtime's key alone`() {
        keys.generateKeyPair("dev_runtime")
        registerLocally()
        auth.setExternalDeviceIdSource { "dev_runtime" }
        auth.resetDeviceIdentity(app)
        assertTrue(keys.hasKey("dev_runtime"))
        assertEquals("dev_runtime", auth.getDeviceId(app))
    }
}
