// test_dds_auth.cpp
// Mock-based tests for the DDS auth flow.
//
// Included by test_main.cpp -- do NOT compile separately.
//
// The JSON readers are the real ones CDdsNodeHttpClient uses
// (DdsCommon/JsonLite.h), so these tests run on any platform.
//

#include <string>
#include <vector>
#include <cstring>
#include "../DdsCommon/JsonLite.h"
#include "../DdsCommon/NodeAddress.h"

namespace TestJsonHelpers
{
    static std::string JsonGetString(const std::string& json, const std::string& key)
    {
        return dds::JsonStringField(json, key);
    }
    static bool JsonGetBool(const std::string& json, const std::string& key, bool defaultVal)
    {
        return dds::JsonBoolField(json, key, defaultVal);
    }
    static std::vector<std::string> JsonGetObjectArray(const std::string& json, const std::string& key)
    {
        return dds::JsonObjectArrayField(json, key);
    }
}

// ============================================================================
// URL formatting tests
// ============================================================================

DDS_TEST(dds_node_default_base_url)
{
    // The default base URL is http://127.0.0.1:5551
    // Verify the expected endpoint paths
    std::string baseUrl = "http://127.0.0.1:5551";
    std::string assertPath = "/v1/session/assert";
    std::string enrolledPath = "/v1/enrolled-users";

    std::string fullAssert = baseUrl + assertPath;
    std::string fullEnrolled = baseUrl + enrolledPath;

    DDS_ASSERT(fullAssert == "http://127.0.0.1:5551/v1/session/assert",
               "Session assert URL must be correctly formed");
    DDS_ASSERT(fullEnrolled == "http://127.0.0.1:5551/v1/enrolled-users",
               "Enrolled users URL must be correctly formed");
}

DDS_TEST(dds_node_enrolled_users_query_param)
{
    // When deviceUrn is provided, it should be appended as a query parameter
    std::string basePath = "/v1/enrolled-users";
    std::string deviceUrn = "urn:dds:device:abc123";

    std::string fullPath = basePath + "?device_urn=" + deviceUrn;

    DDS_ASSERT(fullPath == "/v1/enrolled-users?device_urn=urn:dds:device:abc123",
               "device_urn query parameter must be appended correctly");
}

DDS_TEST(dds_node_url_parsing_strips_scheme)
{
    const dds::NodeAddress a = dds::ParseNodeAddress("http://127.0.0.1:5551");
    DDS_ASSERT(!a.isPipe,             "http:// must select TCP");
    DDS_ASSERT(a.host == "127.0.0.1", "Host must be parsed correctly");
    DDS_ASSERT(a.port == 5551,        "Port must be parsed correctly");
}

DDS_TEST(dds_node_url_parsing_custom_port)
{
    const dds::NodeAddress a = dds::ParseNodeAddress("http://localhost:9090/");
    DDS_ASSERT(a.host == "localhost", "Host must be 'localhost'");
    DDS_ASSERT(a.port == 9090,        "Port must be 9090");
}

DDS_TEST(dds_node_url_parsing_default_port)
{
    const dds::NodeAddress a = dds::ParseNodeAddress("http://node.example/");
    DDS_ASSERT(a.host == "node.example", "Host without a port must be kept whole");
    DDS_ASSERT(a.port == 5551,           "Missing port must mean the default port");
}

// ============================================================================
// JSON payload construction tests for /v1/session/assert
// ============================================================================

DDS_TEST(session_assert_json_payload)
{
    // Construct the JSON payload that PostSessionAssert sends to
    // POST /v1/session/assert (AssertionSessionRequestJson in http.rs).
    // Fields: credential_id, challenge_id, client_data_hash,
    //         authenticator_data, signature.
    std::string credentialId     = "Y3JlZC0xMjM=";
    std::string challengeId      = "chall-session-1234567890abcdef";
    std::string clientDataHash   = "AQIDBA==";  // base64(SHA-256(clientDataJSON))
    std::string authenticatorData = "BQYHCA==";
    std::string signature         = "MEUCIQC+";

    // Build the assertion JSON as DdsAuthBridgeMain does
    std::string json = "{";
    json += "\"credential_id\":\"" + credentialId + "\",";
    json += "\"challenge_id\":\"" + challengeId + "\",";
    json += "\"client_data_hash\":\"" + clientDataHash + "\",";
    json += "\"authenticator_data\":\"" + authenticatorData + "\",";
    json += "\"signature\":\"" + signature + "\"";
    json += "}";

    // Verify all fields are present and extractable
    std::string gotCred  = TestJsonHelpers::JsonGetString(json, "credential_id");
    std::string gotChall = TestJsonHelpers::JsonGetString(json, "challenge_id");
    std::string gotCdh   = TestJsonHelpers::JsonGetString(json, "client_data_hash");
    std::string gotAuth  = TestJsonHelpers::JsonGetString(json, "authenticator_data");
    std::string gotSig   = TestJsonHelpers::JsonGetString(json, "signature");

    DDS_ASSERT(gotCred  == credentialId,      "credential_id must round-trip in JSON");
    DDS_ASSERT(gotChall == challengeId,       "challenge_id must round-trip in JSON");
    DDS_ASSERT(gotCdh   == clientDataHash,    "client_data_hash must round-trip in JSON");
    DDS_ASSERT(gotAuth  == authenticatorData, "authenticator_data must round-trip in JSON");
    DDS_ASSERT(gotSig   == signature,         "signature must round-trip in JSON");
}

DDS_TEST(session_assert_response_success)
{
    // Simulate a successful response from dds-node /v1/session/assert.
    // The Rust API returns: session_id, token_cbor_b64, expires_at.
    std::string response =
        "{\"session_id\":\"sess-001\","
        "\"token_cbor_b64\":\"eyJhbGciOiJSUzI1NiJ9.test\","
        "\"expires_at\":1700000000}";

    std::string sessionId = TestJsonHelpers::JsonGetString(response, "session_id");
    std::string tokenB64  = TestJsonHelpers::JsonGetString(response, "token_cbor_b64");
    DDS_ASSERT(sessionId == "sess-001",
               "session_id must be extracted from success response");
    DDS_ASSERT(tokenB64  == "eyJhbGciOiJSUzI1NiJ9.test",
               "token_cbor_b64 must be extracted from success response");
}

DDS_TEST(session_assert_response_error)
{
    // Simulate an error response from dds-node
    std::string response = "{\"error\":\"invalid_assertion\",\"success\":false}";

    std::string error = TestJsonHelpers::JsonGetString(response, "error");
    DDS_ASSERT(error == "invalid_assertion",
               "error message must be extracted from error response");
}

// ============================================================================
// JSON parsing tests for enrolled-users response
// ============================================================================

DDS_TEST(enrolled_users_parse_empty_list)
{
    std::string response = "{\"users\":[]}";

    auto users = TestJsonHelpers::JsonGetObjectArray(response, "users");
    DDS_ASSERT(users.size() == 0, "Empty user array must yield 0 entries");
}

DDS_TEST(enrolled_users_parse_single_user)
{
    // Matches the Rust /v1/enrolled-users response format:
    // subject_urn (not user_sid), display_name, credential_id
    std::string response =
        "{\"users\":[{\"subject_urn\":\"urn:vouchsafe:alice.4z2vjf6z\","
        "\"display_name\":\"Alice\","
        "\"credential_id\":\"Y3JlZC0x\"}]}";

    auto users = TestJsonHelpers::JsonGetObjectArray(response, "users");
    DDS_ASSERT(users.size() == 1, "Must parse exactly 1 user");

    if (users.size() >= 1)
    {
        std::string urn  = TestJsonHelpers::JsonGetString(users[0], "subject_urn");
        std::string name = TestJsonHelpers::JsonGetString(users[0], "display_name");
        std::string cred = TestJsonHelpers::JsonGetString(users[0], "credential_id");

        DDS_ASSERT(urn  == "urn:vouchsafe:alice.4z2vjf6z", "subject_urn must be parsed correctly");
        DDS_ASSERT(name == "Alice",                        "display_name must be parsed correctly");
        DDS_ASSERT(cred == "Y3JlZC0x",                    "credential_id must be parsed correctly");
    }
}

DDS_TEST(enrolled_users_parse_multiple_users)
{
    std::string response =
        "{\"users\":["
        "{\"subject_urn\":\"urn:vouchsafe:alice.aaa\",\"display_name\":\"Alice\",\"credential_id\":\"c1\"},"
        "{\"subject_urn\":\"urn:vouchsafe:bob.bbb\",\"display_name\":\"Bob\",\"credential_id\":\"c2\"},"
        "{\"subject_urn\":\"urn:vouchsafe:charlie.ccc\",\"display_name\":\"Charlie\",\"credential_id\":\"c3\"}"
        "]}";

    auto users = TestJsonHelpers::JsonGetObjectArray(response, "users");
    DDS_ASSERT(users.size() == 3, "Must parse exactly 3 users");

    if (users.size() >= 3)
    {
        DDS_ASSERT(TestJsonHelpers::JsonGetString(users[0], "display_name") == "Alice",
                   "First user must be Alice");
        DDS_ASSERT(TestJsonHelpers::JsonGetString(users[1], "display_name") == "Bob",
                   "Second user must be Bob");
        DDS_ASSERT(TestJsonHelpers::JsonGetString(users[2], "display_name") == "Charlie",
                   "Third user must be Charlie");
    }
}

DDS_TEST(enrolled_users_parse_missing_key)
{
    // Response without the "users" key
    std::string response = "{\"count\":0}";

    auto users = TestJsonHelpers::JsonGetObjectArray(response, "users");
    DDS_ASSERT(users.size() == 0, "Missing 'users' key must yield 0 entries");
}

DDS_TEST(json_get_bool_parsing)
{
    std::string json = "{\"success\":true,\"active\":false}";

    bool success = TestJsonHelpers::JsonGetBool(json, "success", false);
    bool active  = TestJsonHelpers::JsonGetBool(json, "active", true);
    bool missing = TestJsonHelpers::JsonGetBool(json, "nonexistent", true);

    DDS_ASSERT(success == true,  "success must parse as true");
    DDS_ASSERT(active  == false, "active must parse as false");
    DDS_ASSERT(missing == true,  "missing key must return default value");
}

DDS_TEST(json_get_string_with_escapes)
{
    std::string json = "{\"msg\":\"hello\\nworld\\t!\"}";

    std::string val = TestJsonHelpers::JsonGetString(json, "msg");
    DDS_ASSERT(val == "hello\nworld\t!", "Escaped characters must be unescaped");
}

DDS_TEST(json_get_string_missing_key)
{
    std::string json = "{\"foo\":\"bar\"}";

    std::string val = TestJsonHelpers::JsonGetString(json, "baz");
    DDS_ASSERT(val.empty(), "Missing key must return empty string");
}

DDS_TEST(json_get_string_unicode_escapes)
{
    // serde_json only escapes control characters, but the reader must not
    // turn a \u sequence into the letters "u00e9".
    std::string json = "{\"message\":\"caf\\u00e9 \\ud83d\\ude00 ok\"}";
    DDS_ASSERT(dds::JsonStringField(json, "message") == "caf\xC3\xA9 \xF0\x9F\x98\x80 ok",
               "\\u escapes, including surrogate pairs, must decode to UTF-8");
    DDS_ASSERT(dds::JsonStringField("{\"m\":\"\\uZZZZ\"}", "m") == "?ZZZZ" ||
               dds::JsonStringField("{\"m\":\"\\uZZZZ\"}", "m") == "?uZZZZ",
               "a malformed escape must stay readable and never read past the end");
}

DDS_TEST(json_object_array_cut_off_reply)
{
    // A reply cut off in the middle must not produce a half user.
    auto users = dds::JsonObjectArrayField("{\"users\":[{\"a\":\"1\"},{\"a\":\"2", "users");
    DDS_ASSERT(users.size() == 1, "only complete elements may be returned");
}

DDS_TEST(json_string_array_and_uint64)
{
    const std::string json = "{\"groups\":[\"Users\", \"Remote \\\"X\\\"\"],\"expires_at\": 1712957100}";
    auto g = dds::JsonStringArrayField(json, "groups");
    DDS_ASSERT(g.size() == 2 && g[0] == "Users" && g[1] == "Remote \"X\"",
               "string arrays must keep escaped quotes");
    DDS_ASSERT(dds::JsonUint64Field(json, "expires_at") == 1712957100ull, "numbers must be read");
    DDS_ASSERT(dds::JsonUint64Field(json, "groups") == 0, "a non-number must read as 0");
}

DDS_TEST(utf8_wide_round_trip)
{
    const std::string name = "Zo\xC3\xAB \xE4\xBD\xA0 \xF0\x9F\x94\x91";
    DDS_ASSERT(dds::NarrowUtf8(dds::WidenUtf8(name)) == name,
               "names outside ASCII must survive the round trip");
    DDS_ASSERT(dds::WidenUtf8("a\xFF" "b") == L"a?b", "bad bytes must not swallow the text");
    DDS_ASSERT(dds::WidenUtf8("ab\xE4\xBD") == L"ab??", "a cut-off character must not read past the end");
}
