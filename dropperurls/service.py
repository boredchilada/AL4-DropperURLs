"""DropperURLs: turn download commands in a script into fetchable uri/ files.

URLCreator only emits a uri/ file when one of its heuristics fires (score at least
minimum_maliciousness, a dot in the path basename, a high port, or a tool name in the path).
IoT botnet loaders defeat all four: they pull extensionless payloads from bare IP literals on
port 80, and the URLs score 0 because nothing has flagged them yet. This service applies a
simpler rule: if the script literally invokes a download utility against a URL, that URL is
worth fetching. No scoring gate.
"""

from assemblyline_v4_service.common.base import ServiceBase
from assemblyline_v4_service.common.request import ServiceRequest
from assemblyline_v4_service.common.result import Result, ResultSection, ResultTableSection, ResultTextSection, TableRow
from assemblyline_v4_service.common.task import MaxExtractedExceeded

from dropperurls.analysis import (
    DECODED,
    Download,
    Exclusions,
    find_downloads,
    host_of,
    is_http,
    is_local_host,
    multi_stage,
)
from dropperurls.chain import chain_flags, executed_downloads
from dropperurls.settings import config_fingerprint, config_int, config_list, param_bool, param_int

# Service settings (manifest `config`) and submission parameters. The manifest repeats these values.
# max_uris_limit is a hard ceiling regardless of the max_uris submission parameter.
DEFAULT_MAX_URIS_LIMIT = 200
MAX_URIS_LIMIT_RANGE = (0, 1000)
DEFAULT_EXCLUDED: list[str] = []
DEFAULT_EMIT_URIS = True
DEFAULT_MAX_URIS = 50
DEFAULT_TAG_NON_HTTP = True
CONFIG_DEFAULTS = {"max_uris_limit": DEFAULT_MAX_URIS_LIMIT, "excluded_networks": DEFAULT_EXCLUDED,
                   "excluded_domains": DEFAULT_EXCLUDED}
PARAM_DEFAULTS = {"emit_uris": DEFAULT_EMIT_URIS, "max_uris": DEFAULT_MAX_URIS, "tag_non_http": DEFAULT_TAG_NON_HTTP}
EMITTED = "emitted for download"
LOCAL = "not emitted: local address"
EXCLUDED = "not emitted: excluded by service settings"
DOCUMENTATION_TYPES = {"code/markdown"}


class DropperURLs(ServiceBase):
    def start(self) -> None:
        config = self.config or {}
        self.max_uris_limit = config_int(config, "max_uris_limit", DEFAULT_MAX_URIS_LIMIT,
                                         *MAX_URIS_LIMIT_RANGE, self.log)
        self.exclusions = Exclusions(
            config_list(config, "excluded_networks", DEFAULT_EXCLUDED, self.log),
            config_list(config, "excluded_domains", DEFAULT_EXCLUDED, self.log),
            self.log,
        )

    def get_tool_version(self) -> str | None:
        """AssemblyLine's result cache ignores service settings; this makes a changed setting
        invalidate cached results."""
        return config_fingerprint(self.config)

    def execute(self, request: ServiceRequest) -> None:
        result = Result()
        request.result = result
        with open(request.file_path, "rb") as handle:
            data = handle.read()

        found, tools = find_downloads(data)
        # Documentation shows commands without running them: URLs are still listed, but a chain or
        # a piped download in it is not behaviour.
        runs_commands = request.file_type not in DOCUMENTATION_TYPES
        if not found:
            if runs_commands:
                self._executed(data, result)  # a download piped to a shell needs no URL written out
            return

        # Every URL is listed once, in the table; the other sections only add what is new.
        emit = param_bool(request, "emit_uris", DEFAULT_EMIT_URIS)
        status = self._emit(request, found) if emit else {}
        table = self._findings(found, tools, status, param_bool(request, "tag_non_http", DEFAULT_TAG_NON_HTTP))
        result.add_section(table)
        counted = {url: d for url, d in found.items() if not self.exclusions.excludes(url)}
        self._multi_stage(counted, table)
        if runs_commands:
            self._chain(data, table)
            self._executed(data, table)
        self._bare_ip(counted, table)
        self._encoded(found, table)

    def _emit(self, request: ServiceRequest, found: dict[str, Download]) -> dict[str, str]:
        """Emit uri/ files for URLDownloader and return each URL's status. One bad URL never fails
        the file. Only written-out HTTP(S) URLs are emitted (see Download.fetchable), never a
        loopback, link-local or metadata address."""
        # A value above the service limit is the limit working as designed, not a bad value.
        max_uris = min(param_int(request, "max_uris", DEFAULT_MAX_URIS, 0, MAX_URIS_LIMIT_RANGE[1]),
                       self.max_uris_limit)
        status: dict[str, str] = {}
        limit_hit = False
        for url, download in found.items():
            host, _ = host_of(url)
            if not is_http(url) or not download.fetchable or (host and is_local_host(host)):
                continue
            if self.exclusions.matches(host):
                continue
            if limit_hit or sum(s == EMITTED for s in status.values()) >= max_uris:
                status[url] = f"not emitted: limit (max_uris={max_uris})"
                continue
            try:
                # Request metadata (headers, method) another service stored for this URL, if any.
                request.add_extracted_uri("Download command target", url, request.get_uri_metadata(url))
                status[url] = EMITTED
            except MaxExtractedExceeded:
                limit_hit = True  # AssemblyLine's extracted-file limit: this and later URLs are not emitted
                status[url] = "not emitted: AssemblyLine extracted-file limit"
            except Exception as exc:  # noqa: BLE001
                self.log.warning(f"Could not emit uri for {url}: {exc}")
                status[url] = "not emitted: error"
        return status

    def _findings(self, found: dict[str, Download], tools: set[str], status: dict[str, str],
                  tag_non_http: bool) -> ResultTableSection:
        table = ResultTableSection(f"Download commands ({len(found)} URL(s))")
        table.set_heuristic(1)
        for url, download in found.items():
            host, is_ip = host_of(url)
            local = bool(host) and is_local_host(host or "")
            excluded = self.exclusions.matches(host)
            if local:
                state = LOCAL
            elif excluded:
                state = EXCLUDED
            elif not download.fetchable:
                state = "not emitted: unresolved"
            elif not is_http(url):
                state = "not emitted: URLDownloader fetches only HTTP(S)"
            else:
                state = status.get(url, "not emitted: emit_uris is off")
            table.add_row(TableRow({"URL": url, "Command": ", ".join(sorted(download.commands)),
                                    "How found": download.how, "Status": state}))
            if local or excluded:
                continue  # listed, but a local or operator-excluded address is not an indicator to tag
            if download.fetchable and (is_http(url) or tag_non_http):
                table.add_tag("network.static.uri", url)
            if host:
                table.add_tag("network.static.ip" if is_ip else "network.static.domain", host)
        for tool in sorted(tools):
            table.add_tag("file.behavior", f"Downloader: {tool}")
        return table

    @staticmethod
    def _multi_stage(found: dict[str, Download], parent: ResultSection) -> None:
        stage = multi_stage(list(found))
        if stage is None:
            return
        host, directory, count = stage
        section = ResultTextSection("Multi-stage dropper")
        section.set_heuristic(2)
        section.add_line(f"{count} distinct download URLs in {host}{directory or '/'}: typical of a loader "
                         "fetching one payload per CPU architecture.")
        parent.add_subsection(section)

    @staticmethod
    def _chain(data: bytes, parent: ResultSection) -> None:
        flags = chain_flags(data)
        if not (flags["chmod"] and flags["execute"] and flags["delete"]):
            return
        section = ResultTextSection("Download, execute and self-delete chain")
        section.set_heuristic(3)
        heuristic = section.heuristic
        if heuristic is not None:
            if flags["chmod_777"]:
                heuristic.add_signature_id("chmod_777")
            heuristic.add_signature_id("exec_downloaded")
            heuristic.add_signature_id("self_delete")
        section.add_line("A downloaded file is made executable (chmod), executed and removed.")
        section.add_tag("file.behavior", "Download and execute")
        section.add_tag("file.behavior", "Self-delete")
        parent.add_subsection(section)

    @staticmethod
    def _encoded(found: dict[str, Download], parent: ResultSection) -> None:
        """Heuristic 5: URLs that only appear once base64, escapes or a piped script are decoded."""
        decoded = sum(download.how == DECODED for download in found.values())
        if not decoded:
            return
        section = ResultTextSection("Download URL hidden by encoding")
        section.set_heuristic(5)
        section.add_line(f"{decoded} URL(s) appear only after decoding base64, escape sequences or a piped script "
                         "(How found: decoded).")
        section.add_tag("file.behavior", "Encoded download URL")
        parent.add_subsection(section)

    @staticmethod
    def _bare_ip(found: dict[str, Download], parent: ResultSection) -> None:
        ip_hosts = sorted({host for host, is_ip in map(host_of, found) if host and is_ip and not is_local_host(host)})
        if not ip_hosts:
            return
        section = ResultTextSection("Payload fetched from bare IP address")
        section.set_heuristic(4)
        section.add_line(f"Download host(s) without a DNS name: {', '.join(ip_hosts)}")
        parent.add_subsection(section)

    @staticmethod
    def _executed(data: bytes, parent: ResultSection | Result) -> None:
        """Heuristic 6: the output of a download command goes straight to an interpreter."""
        count = executed_downloads(data)
        if not count:
            return
        section = ResultTextSection("Downloaded content executed directly")
        section.set_heuristic(6)
        section.add_line(f"{count} download command(s) pass their output to an interpreter "
                         "(piped to a shell or script interpreter, or substituted into one).")
        section.add_tag("file.behavior", "Download piped to interpreter")
        if isinstance(parent, Result):
            parent.add_section(section)
        else:
            parent.add_subsection(section)
