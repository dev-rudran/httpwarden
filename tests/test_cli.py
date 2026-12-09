from __future__ import annotations

import json

import pytest

from httpwarden.cli import build_parser, main


class TestBuildParser:
    def test_scan_requires_url_or_file(self, capsys):
        parser = build_parser()
        args = parser.parse_args(["scan"])
        assert args.url is None
        assert args.file is None

    def test_version_flag_exits_zero(self):
        parser = build_parser()
        with pytest.raises(SystemExit) as exc:
            parser.parse_args(["--version"])
        assert exc.value.code == 0


class TestMainScan:
    def test_scan_missing_target_errors(self, capsys):
        with pytest.raises(SystemExit) as exc:
            main(["scan"])
        assert exc.value.code != 0

    def test_scan_console_output(self, test_server, capsys):
        test_server.set_response([])
        code = main(["scan", test_server.url])
        out = capsys.readouterr().out
        assert "Target:" in out
        assert "Score:" in out
        assert code == 0

    def test_scan_json_output_is_valid_json(self, test_server, capsys):
        test_server.set_response([])
        main(["scan", test_server.url, "--format", "json"])
        out = capsys.readouterr().out
        payload = json.loads(out)
        assert payload["tool"] == "httpwarden"
        assert len(payload["results"]) == 1

    def test_scan_sarif_output_is_valid_json(self, test_server, capsys):
        test_server.set_response([])
        main(["scan", test_server.url, "--format", "sarif"])
        out = capsys.readouterr().out
        payload = json.loads(out)
        assert payload["version"] == "2.1.0"

    def test_scan_file_reads_multiple_urls(self, test_server, tmp_path, capsys):
        test_server.set_response([])
        url_file = tmp_path / "urls.txt"
        url_file.write_text(f"{test_server.url}\n# a comment\n{test_server.url}\n")
        main(["scan", "--file", str(url_file)])
        out = capsys.readouterr().out
        assert out.count("Target:") == 2

    def test_connection_error_returns_exit_code_2(self, capsys):
        code = main(["scan", "http://127.0.0.1:1/", "--timeout", "1"])
        capsys.readouterr()
        assert code == 2

    def test_fail_on_grade_triggers_nonzero_exit(self, test_server, capsys):
        test_server.set_response([])  # weak config, grade will be well below A
        code = main(["scan", test_server.url, "--fail-on", "A"])
        capsys.readouterr()
        assert code == 1

    def test_fail_on_low_grade_does_not_trigger(self, test_server, capsys):
        test_server.set_response([])
        code = main(["scan", test_server.url, "--fail-on", "F"])
        capsys.readouterr()
        assert code == 0

    def test_fail_on_numeric_score_triggers(self, test_server, capsys):
        test_server.set_response([])
        code = main(["scan", test_server.url, "--fail-on", "999"])
        capsys.readouterr()
        assert code == 1

    def test_fail_on_numeric_score_does_not_trigger(self, test_server, capsys):
        test_server.set_response([])
        code = main(["scan", test_server.url, "--fail-on", "0"])
        capsys.readouterr()
        assert code == 0

    def test_no_fail_on_always_returns_zero_without_errors(self, test_server, capsys):
        test_server.set_response([])
        code = main(["scan", test_server.url])
        capsys.readouterr()
        assert code == 0
