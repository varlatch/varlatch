# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
#
# Who signs the macOS CLI, and as what. Sourced by sign-macos.sh and
# check-macos.sh. Neither value is secret, and both must stay the same in
# every release: macOS ties a user's Keychain decisions to them.
# shellcheck disable=SC2034
TEAM_ID=2S65PHTWUR
# shellcheck disable=SC2034
CLI_IDENTIFIER=com.varlatch.cli
