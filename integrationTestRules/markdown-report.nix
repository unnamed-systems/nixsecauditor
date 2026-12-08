{ config, lib, ... }:
let
  field =
    key: block:
    let
      ms = builtins.filter (x: x != null) (
        map (builtins.match "\\*\\*${key}:\\*\\* (.*)") (lib.splitString "\n" block)
      );
    in
    if ms == [ ] then null else lib.trim (builtins.head (builtins.head ms));

  blockField =
    key: block:
    let
      chunk = lib.findFirst (c: lib.hasPrefix "**${key}:**" c) null (lib.splitString "\n\n" block);
      lines = if chunk == null then [ ] else lib.splitString "\n" chunk;
    in
    if chunk == null then
      null
    else if builtins.length lines <= 1 then
      ""
    else
      lib.trim (builtins.concatStringsSep "\n" (builtins.tail lines));

  code =
    s:
    let
      m = builtins.match "`(.*)`" s;
    in
    if m == null then s else builtins.head m;

  parse =
    block:
    let
      heading = builtins.head (lib.splitString "\n" block);
      m = builtins.match "(.+) \\(`([^`]*)`\\)" heading;
    in
    {
      name = builtins.elemAt m 0;
      uid = builtins.elemAt m 1;
      severity = field "Severity" block;
      confidence = field "Confidence" block;
      action = field "Action" block;
      location = code (blockField "Location" block);
      evidence = code (blockField "Evidence" block);
      description = blockField "Description" block;
      recommendation = blockField "Recommendation" block;
    };

  findings = map parse (
    builtins.tail (
      lib.splitString "\n## " (
        builtins.readFile config.security.nixsecauditor.report.outPackages.markdown
      )
    )
  );

  escape =
    s: builtins.replaceStrings [ "\\" "\n" "\r" "\t" "\"" ] [ "\\\\" "\\n" "\\r" "\\t" "\\\"" ] s;

  exact = s: lib.escapeRegex (escape s);

  render =
    f:
    escape (
      builtins.concatStringsSep ";" [
        f.uid
        f.name
        f.severity
        f.confidence
        f.action
        f.description
        f.location
        f.evidence
        f.recommendation
      ]
    );
in
{
  config.security.nixsecauditor.rules.nixsecauditor-markdown-report = {
    name = "NixSecAuditor's Markdown report corresponds to findings";
    description = ''
      Ensures that `security.nixsecauditor.report.outPackages.markdown` renders
      `config.security.nixsecauditor.findings` correctly.
    '';

    enable = false;
    matches = map (f: { id = render f; }) findings;

    tests =
      let
        mk =
          module:
          lib.mkMerge [
            module
            {
              security.nixsecauditor.rules.test = {
                name = "test rule";
                description = "test description";
                severity = "info";
                action = "log";

                matches = [
                  { id = "foo"; }
                  {
                    id = "bar";
                    action = "warn";
                    severity = "high";
                    confidence = "medium";
                    location = "/etc/nixos/configuration.nix";
                    evidence = "services.foo.enable = true";
                    recommendation = "disable foo";
                  }
                ];
              };
            }
          ];

        special = {
          location = "path/with|pipe`tick\nnewline";
          evidence = "evidence | `with` backticks\nand newline";
          description = "description with | pipe, `backtick` and\nnew line";
          recommendation = "recommendation with | `pipe` and\nnew line";
        };
      in
      {
        basic = {
          module = mk { };
          expected = [
            (exact "test:foo;test rule;info;high;log;test description;<not provided>;<not provided>;<not provided>")
            (exact "test:bar;test rule;high;medium;warn;test description;/etc/nixos/configuration.nix;services.foo.enable = true;disable foo")
          ];
        };

        ignored = {
          module = mk { security.nixsecauditor.ignored = [ "test:bar" ]; };
          expected = [
            (exact "test:foo;test rule;info;high;log;test description;<not provided>;<not provided>;<not provided>")
            (exact "test:bar;test rule;high;medium;log;test description;/etc/nixos/configuration.nix;services.foo.enable = true;disable foo")
          ];
          forbidden = [ "test:bar;test rule;high;medium;warn;.*" ];
        };

        disabled = {
          module = mk { security.nixsecauditor.rules.test.enable = lib.mkForce false; };
          expected = [ ];
          forbidden = [ ".*" ];
        };

        empty = {
          module = mk { security.nixsecauditor.rules.test.matches = lib.mkForce [ ]; };
          expected = [ ];
          forbidden = [ ".*" ];
        };

        complex-values = {
          module = mk {
            security.nixsecauditor.rules.test = {
              description = lib.mkForce special.description;

              matches = lib.mkForce [
                {
                  id = "foo";
                  inherit (special) location evidence recommendation;
                }
              ];
            };
          };
          expected = [
            (exact (
              builtins.concatStringsSep ";" [
                "test:foo"
                "test rule"
                "info"
                "high"
                "log"
                special.description
                special.location
                special.evidence
                special.recommendation
              ]
            ))
          ];
        };
      };
  };
}
