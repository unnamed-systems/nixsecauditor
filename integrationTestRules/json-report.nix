{ config, lib, ... }:
let
  report = builtins.fromJSON (
    builtins.readFile config.security.nixsecauditor.report.outPackages.json
  );

  renderDatabases =
    databases:
    builtins.concatStringsSep "," (
      lib.concatMap (k: map (v: "${k}=${v}") databases.${k}) (builtins.attrNames databases)
    );

  escape =
    s: builtins.replaceStrings [ "\\" "\n" "\r" "\t" "\"" ] [ "\\\\" "\\n" "\\r" "\\t" "\\\"" ] s;

  renderFinding =
    f:
    escape (
      builtins.concatStringsSep ";" [
        f.uid
        f.action
        f.severity
        f.confidence
        f.name
        f.description
        f.rule_id
        f.match_id
        f.location
        f.evidence
        f.recommendation
        (renderDatabases f.databases)
        (builtins.concatStringsSep "," f.urls)
      ]
    );
in
{
  config.security.nixsecauditor.rules.nixsecauditor-json-report = {
    name = "NixSecAuditor's JSON report corresponds to findings";
    description = ''
      Ensures that `security.nixsecauditor.report.outPackages.json` serializes
      `config.security.nixsecauditor.findings` correctly.
    '';

    enable = false;
    matches = map (f: { id = renderFinding f; }) report;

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

        exact = s: lib.escapeRegex (escape s);
      in
      {
        mixed = {
          module = mk { };
          expected = [
            (exact "test:foo;log;info;high;test rule;test description;test;foo;<not provided>;<not provided>;<not provided>;;")
            (exact "test:bar;warn;high;medium;test rule;test description;test;bar;/etc/nixos/configuration.nix;services.foo.enable = true;disable foo;;")
          ];
        };

        ignored = {
          module = mk { security.nixsecauditor.ignored = [ "test:bar" ]; };
          expected = [
            (exact "test:foo;log;info;high;test rule;test description;test;foo;<not provided>;<not provided>;<not provided>;;")
            (exact "test:bar;log;high;medium;test rule;test description;test;bar;/etc/nixos/configuration.nix;services.foo.enable = true;disable foo;;")
          ];
          forbidden = [ "test:bar;warn;.*" ];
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

        databases-and-urls = {
          module = mk {
            security.nixsecauditor.rules.test = {
              databases.cwe = [ "CWE-1" ];
              urls = [ "https://example.com/rule" ];
              matches = lib.mkForce [
                {
                  id = "foo";
                  databases.cve = [ "CVE-2024-0001" ];
                  urls = [ "https://example.com/match" ];
                }
              ];
            };
          };
          expected = [
            (exact "test:foo;log;info;high;test rule;test description;test;foo;<not provided>;<not provided>;<not provided>;cve=CVE-2024-0001,cwe=CWE-1;https://example.com/rule,https://example.com/match")
          ];
        };

        complex-name = {
          module = mk {
            security.nixsecauditor.rules.test = {
              name = lib.mkForce "test \"rule\" \\ ünïcode";
              description = lib.mkForce "description \"\" \\ \nnew line";
              matches = lib.mkForce [
                {
                  id = "foo";
                  recommendation = lib.mkForce "foo \"bar\" \\ baz \nbar";
                }
              ];
            };
          };
          expected = [
            (exact "test:foo;log;info;high;test \"rule\" \\ ünïcode;description \"\" \\ \nnew line;test;foo;<not provided>;<not provided>;foo \"bar\" \\ baz \nbar;;")
          ];
        };
      };
  };
}
