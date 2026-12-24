#!/usr/bin/env bash
#
# Compila android/IconExtractor.java a android/icon-extractor.dex, el extractor
# de iconos que el daemon empuja al telefono (ver daemon/src/icons.rs). El dex
# va versionado: este script sirve para regenerarlo cuando se toca el .java.
#
# Necesita un JDK y el SDK de Android (android.jar + d8). Las rutas se toman del
# entorno y se pueden fijar:
#   ANDROID_HOME / ANDROID_SDK_ROOT   raiz del SDK (por omision ~/Android/Sdk)
#   ANDROID_PLATFORM                  plataforma (por omision android-35)
#   ANDROID_BUILD_TOOLS               build-tools (por omision 35.0.0)
#   JAVAC                             el compilador (por omision javac del PATH)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
platform="${ANDROID_PLATFORM:-android-35}"
build_tools="${ANDROID_BUILD_TOOLS:-35.0.0}"
android_jar="$sdk/platforms/$platform/android.jar"
d8="$sdk/build-tools/$build_tools/d8"
javac="${JAVAC:-javac}"

for path in "$android_jar" "$d8"; do
  [ -e "$path" ] || { echo "falta $path — revisá ANDROID_HOME/ANDROID_PLATFORM/ANDROID_BUILD_TOOLS" >&2; exit 1; }
done

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# `app_process` carga bytecode de Java 8; se compila contra ese nivel.
"$javac" -source 8 -target 8 -bootclasspath "$android_jar" -d "$tmp" "$here/IconExtractor.java"
"$d8" --min-api 24 --output "$tmp" "$tmp/net/vasak/os/connect/IconExtractor.class"
cp "$tmp/classes.dex" "$here/icon-extractor.dex"
echo "escrito $here/icon-extractor.dex"
