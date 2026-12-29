#!/bin/bash

# Use the same local overrides as a developer build.
: "${KCSSH_TEAM_ID:?Missing KCSSH_TEAM_ID}" "${KCSSH_BASE_BUNDLE_ID:?Missing KCSSH_BASE_BUNDLE_ID}"
printf '%s\n' "SECRETIVE_DEVELOPMENT_TEAM_OSS = $KCSSH_TEAM_ID" \
    "SECRETIVE_BASE_BUNDLE_ID_OSS = $KCSSH_BASE_BUNDLE_ID" \
    "KCSSH_REPOSITORY = $GITHUB_REPOSITORY" > Sources/Config/OpenSource.xcconfig || exit 1

# Import certificate and private key
echo $SIGNING_DATA | base64 -d -o Signing.p12
security create-keychain -p ci ci.keychain
security default-keychain -s ci.keychain
security list-keychains -s ci.keychain
security import ./Signing.p12 -k ci.keychain -P $SIGNING_PASSWORD -A
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k ci ci.keychain

# Import Profiles
mkdir -p ~/Library/MobileDevice/Provisioning\ Profiles
echo $HOST_PROFILE_DATA | base64 -d -o Host.provisionprofile
HOST_UUID=`grep UUID -A1 -a Host.provisionprofile | grep -io "[-A-F0-9]\{36\}"`
cp Host.provisionprofile ~/Library/MobileDevice/Provisioning\ Profiles/$HOST_UUID.provisionprofile
echo $AGENT_PROFILE_DATA | base64 -d -o Agent.provisionprofile
AGENT_UUID=`grep UUID -A1 -a Agent.provisionprofile | grep -io "[-A-F0-9]\{36\}"`
cp Agent.provisionprofile ~/Library/MobileDevice/Provisioning\ Profiles/$AGENT_UUID.provisionprofile

# Create directories for ASC key
mkdir ~/.private_keys
echo -n "$APPLE_API_KEY_DATA" > ~/.private_keys/AuthKey_$APPLE_API_KEY_ID.p8
