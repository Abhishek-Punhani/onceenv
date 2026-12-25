// Finds the onceenv binary for this platform. It comes in an optional dependency,
// so nothing is downloaded and no script runs during the install.
"use strict";
module.exports = function binary() {
  const name = `@onceenv/${process.platform}-${process.arch}`;
  try {
    return require.resolve(`${name}/bin/onceenv${process.platform === "win32" ? ".exe" : ""}`);
  } catch {
    throw new Error(`the package ${name} is not installed. If you installed with --omit=optional or --no-optional, install again without it. ` +
      "If your platform is not supported, use: go install github.com/Abhishek-Punhani/onceenv/cmd/onceenv@latest");
  }
};
