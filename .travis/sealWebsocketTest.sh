#!/usr/bin/env bash

# Sealed-build Travis test driver for tomcat-embed-websocket.
# Runs the WebSocket test suite (org/apache/tomcat/websocket/**) on the NIO and
# NIO2 connectors and prints per-suite results, every skipped test with its
# reason, and pass/fail totals as the last output of the job.

set -e

# The test TLS fixtures shipped at this tag (localhost-rsa*.jks, valid
# 2021-02-17 .. 2023-02-17) have expired; ca.jks holds no private key, so a
# fresh test CA and server key are minted in the working copy before testing.
CERTDIR=test/org/apache/tomcat/util/net
CTMP=$(mktemp -d)
(
  cd "$CERTDIR"
  rm -f ca.jks ca-cert.pem localhost-rsa.jks localhost-rsa-copy1.jks localhost-rsa-cert.pem localhost-rsa-key.pem
  keytool -genkeypair -alias ca -keyalg RSA -keysize 2048 -sigalg SHA256withRSA \
    -dname "CN=Apache Tomcat Test CA" -validity 3650 -ext bc:c \
    -keystore "$CTMP/ca-full.jks" -storetype JKS -storepass changeit -keypass changeit
  keytool -exportcert -alias ca -keystore "$CTMP/ca-full.jks" -storepass changeit -rfc -file ca-cert.pem
  keytool -importcert -noprompt -alias ca -file ca-cert.pem -keystore ca.jks -storetype JKS -storepass changeit

  keytool -genkeypair -alias tomcat -keyalg RSA -keysize 2048 -sigalg SHA256withRSA \
    -dname "CN=localhost" -validity 3650 -ext "san=dns:localhost,ip:127.0.0.1" \
    -keystore localhost-rsa.jks -storetype JKS -storepass changeit -keypass changeit
  keytool -certreq -alias tomcat -keystore localhost-rsa.jks -storepass changeit -file "$CTMP/localhost.csr"
  keytool -gencert -alias ca -keystore "$CTMP/ca-full.jks" -storepass changeit -validity 3650 \
    -ext "san=dns:localhost,ip:127.0.0.1" -rfc -infile "$CTMP/localhost.csr" -outfile "$CTMP/localhost-cert.pem"
  keytool -importcert -noprompt -alias ca -file ca-cert.pem -keystore localhost-rsa.jks -storepass changeit
  keytool -importcert -noprompt -alias tomcat -file "$CTMP/localhost-cert.pem" -keystore localhost-rsa.jks \
    -storepass changeit -keypass changeit

  keytool -importkeystore -noprompt -srckeystore localhost-rsa.jks -srcalias tomcat \
    -srcstorepass changeit -srckeypass changeit \
    -destkeystore localhost-rsa-copy1.jks -deststoretype JKS -deststorepass changeit -destkeypass tomcatpass
  keytool -importkeystore -noprompt -srckeystore localhost-rsa.jks -srcalias tomcat \
    -srcstorepass changeit -srckeypass changeit \
    -destkeystore "$CTMP/localhost.p12" -deststoretype PKCS12 -deststorepass changeit -destkeypass changeit
  openssl pkcs12 -in "$CTMP/localhost.p12" -passin pass:changeit -nocerts -nodes -out localhost-rsa-key.pem
  grep -q 'PRIVATE KEY' localhost-rsa-key.pem
  cat "$CTMP/localhost-cert.pem" ca-cert.pem > localhost-rsa-cert.pem
  keytool -list -v -keystore localhost-rsa.jks -storepass changeit | grep -E 'Alias name|Valid from|Owner|Issuer'
)
rm -rf "$CTMP"

TEST_NAME="org/apache/tomcat/websocket/**/Test*.java"
LOGDIR=output/build/logs
rm -rf "$LOGDIR"

set +e
# Ant output goes to a file (Travis caps job logs at 4MB); per-suite results
# are printed from the JUnit reports below.
# Sessions whose peer never answers the close message now stay registered until
# the WebSocket session close timeout (30s, CVE-2024-23672) expires, so the run
# can exceed Travis' 10 minute no-output limit; print a heartbeat meanwhile.
ant -Dtest.name="${TEST_NAME}" test-nio test-nio2 > ant-test.log 2>&1 &
ANT_PID=$!
SECS=0
while kill -0 "$ANT_PID" 2>/dev/null; do
    sleep 10
    SECS=$((SECS + 10))
    if [ $((SECS % 300)) -eq 0 ]; then
        echo "ant test still running (${SECS}s)..."
    fi
done
wait "$ANT_PID"
ANT_RC=$?
set +x
grep -E '\[junit\] (Running|Tests run)' ant-test.log

echo
echo "================ Test summary (ant rc=${ANT_RC}) ================"
shopt -s nullglob
LOGS=("$LOGDIR"/TEST-*.txt)
TOTAL_RUN=0; TOTAL_FAIL=0; TOTAL_ERR=0; TOTAL_SKIP=0; MISSING=0
parse() { sed -n 's/^Tests run: \([0-9]*\), Failures: \([0-9]*\), Errors: \([0-9]*\), Skipped: \([0-9]*\).*/\1 \2 \3 \4/p'; }
for f in "${LOGS[@]}"; do
    HDR=$(grep -m1 '^Tests run:' "$f")
    if [ -z "$HDR" ]; then
        echo "$(basename "$f"): NO SUMMARY LINE (suite did not complete)"
        MISSING=$((MISSING + 1))
        continue
    fi
    echo "$(basename "$f"): $HDR"
    read -r R F E S <<< "$(echo "$HDR" | parse)"
    TOTAL_RUN=$((TOTAL_RUN + ${R:-0})); TOTAL_FAIL=$((TOTAL_FAIL + ${F:-0}))
    TOTAL_ERR=$((TOTAL_ERR + ${E:-0})); TOTAL_SKIP=$((TOTAL_SKIP + ${S:-0}))
done

report_cases() {
    local marker="$1" label="$2" nlines="$3"
    for f in "${LOGS[@]}"; do
        awk -v marker="$marker" -v label="$label" -v nlines="$nlines" -v file="$(basename "$f")" '
            /^Testsuite: / { suite=$2; pending=0; next }
            /^Testcase: /  { tc=$2; pending=0; next }
            $0 ~ marker    { printf "  [%s] %s.%s (%s)\n", label, suite, tc, file; pending=nlines; next }
            pending > 0    { if ($0 == "") { pending=0 } else { print "        " $0; pending-- } ; next }
        ' "$f"
    done
}

echo
echo "---------------- Failed testcases ----------------"
report_cases '^\tFAILED' 'FAILED' 3
echo
echo "---------------- Errored testcases ----------------"
report_cases '^\tCaused an ERROR' 'ERROR' 3
echo
echo "---------------- Skipped testcases ----------------"
report_cases '^\tSKIPPED' 'SKIPPED' 1
echo
echo "---------------- Skip reasons (from the test source: @Ignore / Assume) ----------------"
for f in "${LOGS[@]}"; do
    grep -q $'^\tSKIPPED' "$f" || continue
    SUITE=$(grep -m1 '^Testsuite: ' "$f" | awk '{print $2}')
    SRC="test/$(echo "$SUITE" | tr . /).java"
    if [ -f "$SRC" ]; then
        grep -n -E '@Ignore|Assume\.' "$SRC" | sed "s|^|  ${SUITE} ($(basename "$f")): |"
    else
        echo "  ${SUITE} ($(basename "$f")): source not found"
    fi
done
echo
echo "---------------- Per-connector totals ----------------"
for LEG in NIO NIO2; do
    LR=0; LF=0; LE=0; LS=0
    for f in "$LOGDIR"/TEST-*."$LEG".txt; do
        read -r R F E S <<< "$(grep -m1 '^Tests run:' "$f" | parse)"
        LR=$((LR + ${R:-0})); LF=$((LF + ${F:-0})); LE=$((LE + ${E:-0})); LS=$((LS + ${S:-0}))
    done
    echo "${LEG} connector: Tests run: ${LR}, Passed: $((LR - LF - LE - LS)), Failures: ${LF}, Errors: ${LE}, Skipped: ${LS}"
done

TOTAL_PASS=$((TOTAL_RUN - TOTAL_FAIL - TOTAL_ERR - TOTAL_SKIP))
echo
echo "================ Grand totals ================"
echo "Suites: ${#LOGS[@]}"
echo "Tests run: ${TOTAL_RUN}, Passed: ${TOTAL_PASS}, Failures: ${TOTAL_FAIL}, Errors: ${TOTAL_ERR}, Skipped: ${TOTAL_SKIP}"

if [ "$ANT_RC" -ne 0 ]; then
    echo "FAIL: ant exited with ${ANT_RC}"
    tail -n 100 ant-test.log
    exit 1
fi
if [ "${#LOGS[@]}" -eq 0 ] || [ "$TOTAL_RUN" -eq 0 ]; then
    echo "FAIL: zero tests ran for test.name=${TEST_NAME}"; exit 1
fi
if [ "$MISSING" -ne 0 ] || [ "$TOTAL_FAIL" -ne 0 ] || [ "$TOTAL_ERR" -ne 0 ]; then
    echo "FAIL: ${TOTAL_FAIL} failures, ${TOTAL_ERR} errors, ${MISSING} incomplete suites"; exit 1
fi
echo "SUCCESS: all ${TOTAL_PASS} executed tests passed (${TOTAL_SKIP} skipped)"
