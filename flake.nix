{
  description = "SandboxShell — Simple Sandbox Environment Creator Directly Within the Terminal";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;

      mkSandboxShell = pkgs:
        let
          stdenv = pkgs.gcc14Stdenv;
        in
        stdenv.mkDerivation {
          pname = "sandboxshell";
          version = "0.0.1";

          src = nixpkgs.lib.cleanSource self;

          nativeBuildInputs = [
            pkgs.cmake
            pkgs.ninja
            pkgs.pkg-config
          ];

          buildInputs = [
            pkgs.libxcrypt
          ];

          nativeCheckInputs = [
            pkgs.gtest
          ];

          cmakeFlags = [
            "-DCMAKE_BUILD_TYPE=Release"
            "-DSANDBOX_ENABLE_SANITIZERS=OFF"
            "-DSANDBOX_BUILD_TESTS=ON"
          ];

          # Nix's build sandbox disallows nested unprivileged user namespaces, so
          # run all unit tests that do not require nested CLONE_NEWUSER here.
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            ctest --output-on-failure -E '^(Container_|unotify_)'
            runHook postCheck
          '';

          postInstall = ''
            install -Dm644 "$src/LICENSE" "$out/share/licenses/sandboxshell/LICENSE"
            install -Dm644 "$src/NOTICE"  "$out/share/licenses/sandboxshell/NOTICE"
            install -Dm644 "$src/README.md" "$out/share/doc/sandboxshell/README.md"
            install -Dm644 "$src/GUIDE.md"  "$out/share/doc/sandboxshell/GUIDE.md"
          '';

          meta = with nixpkgs.lib; {
            description = "Simple sandbox environment creator directly within the terminal";
            longDescription = ''
              SandboxShell is a Linux command-line tool for safely testing software
              installations, package upgrades, scripts, or configuration changes using
              unprivileged namespaces, OverlayFS, and transactional commit/rollback.
            '';
            homepage = "https://github.com/tuan6100/Sandbox-Shell";
            license = licenses.asl20;
            platforms = platforms.linux;
            mainProgram = "sandboxshell";
          };
        };
    in
    {
      overlays.default = final: prev: {
        sandboxshell = mkSandboxShell final;
      };

      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          pkg = mkSandboxShell pkgs;
        in
        {
          sandboxshell = pkg;
          default = pkg;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.sandboxshell}/bin/sandboxshell";
        };
        sandboxshell = {
          type = "app";
          program = "${self.packages.${system}.sandboxshell}/bin/sandboxshell";
        };
      });

      checks = forAllSystems (system: {
        sandboxshell = self.packages.${system}.sandboxshell;
      });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell.override { stdenv = pkgs.gcc14Stdenv; } {
            packages = with pkgs; [
              cmake
              ninja
              pkg-config
              libxcrypt
              gtest
              python3
              valgrind
              gcovr
              doxygen
            ];
          };
        });
    };
}
