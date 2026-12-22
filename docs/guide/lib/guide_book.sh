#!/usr/bin/env bash
# Chapter list and per-language metadata shared by the operator guide builders
# (build-pdf.sh, build-epub.sh, build-kindle.sh). Source this file; it only
# defines variables and functions.

GUIDE_BOOK_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

GUIDE_BOOK_CHAPTERS=(
  "00-preface.md"
  "01-introduction.md"
  "02-quickstart.md"
  "03-binary-deployment.md"
  "04-container-deployment.md"
  "05-routing-upstream-pool.md"
  "06-upstream-http2.md"
  "07-waf-tuning.md"
  "08-fp-tuner-api.md"
  "09-request-security-plugins.md"
  "10-php-fpm-runtime-apps.md"
  "11-psgi-runtime.md"
  "12-scheduled-tasks.md"
  "13-db-operations.md"
  "14-listener-reuseport.md"
  "15-http3-tls.md"
  "16-iot-edge-enrollment.md"
  "17-remote-ssh.md"
  "18-benchmark-regression.md"
  "19-static-fastpath.md"
  "A-operator-reference.md"
  "B-release-notes.md"
)

# guide_book_load LANG VERSION
#
# Sets GUIDE_BOOK_LANG, GUIDE_BOOK_DIR, GUIDE_BOOK_TITLE, GUIDE_BOOK_SUBTITLE,
# GUIDE_BOOK_COVER_EYEBROW, GUIDE_BOOK_COVER_TAGLINE, GUIDE_BOOK_META_VERSION,
# GUIDE_BOOK_EDITION_SUBTITLE and GUIDE_BOOK_TOC_TITLE for LANG. Returns 1 for
# an unknown LANG.
guide_book_load() {
  local lang="$1"
  local version="$2"

  case "$lang" in
    ja)
      GUIDE_BOOK_LANG="ja"
      GUIDE_BOOK_DIR="$GUIDE_BOOK_ROOT/ja"
      GUIDE_BOOK_TITLE="tukuyomi 運用ガイド（日本語版）"
      GUIDE_BOOK_SUBTITLE="IoT／Edge WAF ゲートウェイの導入と運用"
      GUIDE_BOOK_COVER_EYEBROW="Operation Guide"
      GUIDE_BOOK_COVER_TAGLINE="運用ガイド"
      GUIDE_BOOK_META_VERSION="${version} ベース"
      GUIDE_BOOK_EDITION_SUBTITLE="${GUIDE_BOOK_SUBTITLE}（${GUIDE_BOOK_META_VERSION}）"
      GUIDE_BOOK_TOC_TITLE="目次"
      ;;
    en)
      GUIDE_BOOK_LANG="en"
      GUIDE_BOOK_DIR="$GUIDE_BOOK_ROOT/en"
      GUIDE_BOOK_TITLE="tukuyomi Operation Guide (English Edition)"
      GUIDE_BOOK_SUBTITLE="Deploying and Operating an IoT/Edge WAF Gateway"
      GUIDE_BOOK_COVER_EYEBROW="English Edition"
      GUIDE_BOOK_COVER_TAGLINE="Operation Guide"
      GUIDE_BOOK_META_VERSION="based on ${version}"
      GUIDE_BOOK_EDITION_SUBTITLE="${GUIDE_BOOK_SUBTITLE} (${GUIDE_BOOK_META_VERSION})"
      GUIDE_BOOK_TOC_TITLE="Contents"
      ;;
    *)
      return 1
      ;;
  esac
}

# guide_book_load_kindle LANG VERSION
#
# Calls guide_book_load, then sets the Kindle edition metadata:
# GUIDE_KINDLE_TITLE, GUIDE_KINDLE_SUBTITLE, GUIDE_KINDLE_EDITION,
# GUIDE_KINDLE_AUTHOR, GUIDE_KINDLE_PUBLISHER, GUIDE_KINDLE_DATE_FORMAT (a
# date(1) format for the C locale) and the colophon labels
# GUIDE_KINDLE_COLOPHON_TITLE, GUIDE_KINDLE_LABEL_VERSION,
# GUIDE_KINDLE_LABEL_DATE, GUIDE_KINDLE_LABEL_AUTHOR,
# GUIDE_KINDLE_LABEL_PUBLISHER and GUIDE_KINDLE_LABEL_PROJECT. VERSION must be
# a release tag (vMAJOR.MINOR.PATCH); the subtitle names only the major
# series, because the title and subtitle of a published Kindle eBook cannot
# change.
# Returns 1 for a LANG without a Kindle edition and for any other VERSION.
guide_book_load_kindle() {
  local lang="$1"
  local version="$2"

  if [[ ! "$version" =~ ^v([0-9]+)\.[0-9]+\.[0-9]+$ ]]; then
    return 1
  fi
  local major="${BASH_REMATCH[1]}"

  case "$lang" in
    ja)
      guide_book_load ja "$version"
      GUIDE_KINDLE_TITLE="tukuyomi 運用ガイド"
      GUIDE_KINDLE_EDITION="v${major}.x 対応"
      GUIDE_KINDLE_SUBTITLE="${GUIDE_BOOK_SUBTITLE}（${GUIDE_KINDLE_EDITION}）"
      GUIDE_KINDLE_AUTHOR="Kazu"
      GUIDE_KINDLE_PUBLISHER="VRIL-DEV"
      GUIDE_KINDLE_DATE_FORMAT="%Y年%-m月%-d日"
      GUIDE_KINDLE_COLOPHON_TITLE="奥付"
      GUIDE_KINDLE_LABEL_VERSION="執筆時のバージョン"
      GUIDE_KINDLE_LABEL_DATE="発行日"
      GUIDE_KINDLE_LABEL_AUTHOR="著者"
      GUIDE_KINDLE_LABEL_PUBLISHER="発行"
      GUIDE_KINDLE_LABEL_PROJECT="プロジェクト"
      ;;
    en)
      guide_book_load en "$version"
      GUIDE_KINDLE_TITLE="tukuyomi Operation Guide"
      GUIDE_KINDLE_EDITION="for v${major}.x"
      GUIDE_KINDLE_SUBTITLE="${GUIDE_BOOK_SUBTITLE} (${GUIDE_KINDLE_EDITION})"
      GUIDE_KINDLE_AUTHOR="Kazu"
      GUIDE_KINDLE_PUBLISHER="VRIL-DEV"
      GUIDE_KINDLE_DATE_FORMAT="%B %-d, %Y"
      GUIDE_KINDLE_COLOPHON_TITLE="Colophon"
      GUIDE_KINDLE_LABEL_VERSION="Written for"
      GUIDE_KINDLE_LABEL_DATE="Published"
      GUIDE_KINDLE_LABEL_AUTHOR="Author"
      GUIDE_KINDLE_LABEL_PUBLISHER="Publisher"
      GUIDE_KINDLE_LABEL_PROJECT="Project"
      ;;
    *)
      return 1
      ;;
  esac
}
