package com.dds.android.node

/** The functions of libdds_android (DESIGN.md section 4). Each returns JSON and never throws. */
object NativeNode {
    external fun nativeStart(dataDir: String, passphrase: ByteArray): String
    external fun nativeStop(): String
    external fun nativeState(): String
    external fun nativeRequest(method: String, path: String, body: String?): String
    external fun nativeCreateJoinRequest(dataDir: String, passphrase: ByteArray, deviceName: String): String
    external fun nativeInspectJoinFile(dataDir: String, passphrase: ByteArray, joinFile: ByteArray): String
    external fun nativeApplyJoinFile(dataDir: String, passphrase: ByteArray, joinFile: ByteArray): String
    external fun nativeLogTail(dataDir: String, maxLines: Int): String

    /** Loads the library once. False when this build does not contain it. */
    val available: Boolean by lazy { runCatching { System.loadLibrary("dds_android") }.isSuccess }
}
