package com.dds.android.core

/** The policy templates of the console. */
object Templates {
    val platforms = listOf("windows", "macos", "linux")

    fun publisherPurpose(platform: String) = "dds:policy-publisher-$platform"

    val all: List<Pair<String, String>> = listOf(
        "Registry value" to """
            {
              "policy_id": "security/example-registry",
              "display_name": "Example registry value",
              "version": 1,
              "scope": {},
              "settings": [],
              "enforcement": "Enforce",
              "windows": {
                "registry": [
                  {
                    "hive": "LocalMachine",
                    "key": "SOFTWARE\\Policies\\DDS\\Example",
                    "name": "Enabled",
                    "value": { "Dword": 1 },
                    "action": "Set"
                  }
                ]
              }
            }
        """.trimIndent(),
        "Service config" to """
            {
              "policy_id": "services/example",
              "display_name": "Example service config",
              "version": 1,
              "scope": {},
              "settings": [],
              "enforcement": "Enforce",
              "windows": {
                "services": [
                  { "name": "RemoteRegistry", "start_type": "Disabled", "action": "Stop" }
                ]
              }
            }
        """.trimIndent(),
        "Password policy" to """
            {
              "policy_id": "security/password-policy",
              "display_name": "Password policy",
              "version": 1,
              "scope": {},
              "settings": [],
              "enforcement": "Enforce",
              "windows": {
                "password_policy": {
                  "min_length": 12,
                  "max_age_days": 90,
                  "complexity_required": true,
                  "lockout_threshold": 5,
                  "lockout_duration_minutes": 15
                }
              }
            }
        """.trimIndent(),
        "Local account" to """
            {
              "policy_id": "windows/account/svc-example",
              "display_name": "Local account: svc-example",
              "version": 1,
              "scope": {},
              "settings": [],
              "enforcement": "Enforce",
              "windows": {
                "local_accounts": [
                  {
                    "username": "svc-example",
                    "action": "Create",
                    "full_name": "Example Service Account",
                    "groups": ["Users"],
                    "password_never_expires": true
                  }
                ]
              }
            }
        """.trimIndent(),
        "Empty" to "",
    )
}
