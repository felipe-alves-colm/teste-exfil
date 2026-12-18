#!/usr/bin/env python3
"""Gera telemetria de teste para HUNT-001 a HUNT-006.

Python 3.10+ e biblioteca padrão. Os modos conferir e eventos usam os seis
KQLs originais e geram consultas sintéticas, JSONL e gabarito CSV.
O modo real cria atividade local controlada em um endpoint de teste
monitorado pelo Defender. Ele grava um manifesto com o horário e o marcador.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def schema(specification: str) -> dict[str, str]:
    return dict(column.split(":") for column in specification.split())


COMMON = schema("Timestamp:datetime DeviceId:string DeviceName:string ActionType:string ReportId:long")
INITIATOR = schema("""
    InitiatingProcessFileName:string InitiatingProcessParentFileName:string
    InitiatingProcessCommandLine:string InitiatingProcessAccountName:string
    InitiatingProcessAccountDomain:string InitiatingProcessUniqueId:string
    InitiatingProcessId:long InitiatingProcessCreationTime:datetime
    InitiatingProcessSHA256:string InitiatingProcessSessionId:long
""")
SCHEMAS = {
    "DeviceProcessEvents": COMMON | schema("""
        FileName:string FolderPath:string SHA256:string ProcessCommandLine:string
        ProcessId:long ProcessCreationTime:datetime ProcessUniqueId:string
        AccountName:string AccountDomain:string InitiatingProcessFileName:string
        CreatedProcessSessionId:long
    """),
    "DeviceNetworkEvents": COMMON | INITIATOR | schema("""
        RemoteIP:string RemotePort:int RemoteIPType:string RemoteUrl:string Protocol:string
        InitiatingProcessParentId:long InitiatingProcessParentCreationTime:datetime
    """),
    "DeviceFileEvents": COMMON | INITIATOR | schema("""
        FileName:string PreviousFileName:string FolderPath:string PreviousFolderPath:string
        FileSize:long SHA256:string
    """),
    "DeviceRegistryEvents": COMMON | INITIATOR | schema("""
        RegistryKey:string RegistryValueName:string RegistryValueData:string
    """),
}
TABLE_PATTERN = re.compile(
    r"^([ \t]*(?:let[ \t]+\w+[ \t]*=[ \t]*(?:materialize\([ \t]*)?)?)("
    + "|".join(SCHEMAS) + r")(?=[ \t]*(?:\||$))",
    re.MULTILINE,
)
TABLES_BY_HUNT = {
    1: {"DeviceProcessEvents", "DeviceNetworkEvents"},
    2: {"DeviceProcessEvents", "DeviceNetworkEvents"},
    3: {"DeviceProcessEvents", "DeviceFileEvents"},
    4: {"DeviceProcessEvents", "DeviceNetworkEvents", "DeviceRegistryEvents"},
    5: {"DeviceFileEvents"},
    6: {"DeviceProcessEvents", "DeviceFileEvents"},
}
DEFAULTS = {"string": "", "long": None, "int": None, "datetime": None}
OUTPUT_DIR = r"C:\fixture\aprovado"

AUTHORIZATION = {
    1: {"AllowedHosts": ["host-aprovado.hunt.invalid"],
        "AllowedDomains": ["dominio-aprovado.hunt.invalid"], "AllowedIPv4Cidrs": ["192.0.2.0/24"]},
    2: {"AllowedRepositories": ["git.hunt.invalid/projeto/repo-aprovado"]},
    3: {"AllowedProcesses": ["vboxsvc"]},
    4: {"AllowedHosts": ["vpn-aprovada.hunt.invalid"]},
    5: {"AllowedProcessDirectories": [r"builder|c:\fixture\aprovado|c:\fixture\aprovado"]},
    6: {"AllowedProcessDirectories": [r"explorer|c:\fixture\aprovado"]},
}


@dataclass
class Event:
    table: str
    row: dict[str, Any]
    scenario: str
    expected: dict[str, Any] | None


@dataclass
class Fixture:
    hunt: int
    batch: int
    events: list[Event] = field(default_factory=list)

    def add(self, table: str, scenario: str, offset: int, expected: dict[str, Any] | None,
            **fields: Any) -> dict[str, Any]:
        device = f"fixture-hunt{self.hunt:03}-{self.batch:04}"
        row = {
            "Timestamp": offset,
            "DeviceId": device,
            "DeviceName": f"{device}.hunt.invalid",
            "ReportId": self.batch * 1000 + len(self.events) + 1,
            **fields,
        }
        unknown = row.keys() - SCHEMAS[table].keys()
        if unknown:
            raise ValueError(f"Campos ausentes no schema de {table}: {sorted(unknown)}")
        self.events.append(Event(table, row, scenario, expected))
        return row

    def process(self, scenario: str, name: str, expected: dict[str, Any] | None,
                command: str | None = None, offset: int = 30) -> dict[str, Any]:
        pid = 2000 + len(self.events)
        return self.add("DeviceProcessEvents", scenario, offset, expected,
                        ActionType="ProcessCreated", FileName=name, FolderPath=r"C:\fixture\bin",
                        ProcessCommandLine=command or name, ProcessId=pid,
                        ProcessCreationTime=offset, ProcessUniqueId=f"fixture-process-{pid}",
                        AccountName="analista-sintetico", AccountDomain="LAB",
                        InitiatingProcessFileName="fixture-parent.exe", CreatedProcessSessionId=1)

    @staticmethod
    def initiator(process: dict[str, Any]) -> dict[str, Any]:
        return {
            "InitiatingProcessFileName": process["FileName"],
            "InitiatingProcessParentFileName": process["InitiatingProcessFileName"],
            "InitiatingProcessCommandLine": process["ProcessCommandLine"],
            "InitiatingProcessId": process["ProcessId"],
            "InitiatingProcessCreationTime": process["ProcessCreationTime"],
            "InitiatingProcessUniqueId": process["ProcessUniqueId"],
            "InitiatingProcessAccountName": process["AccountName"],
            "InitiatingProcessAccountDomain": process["AccountDomain"],
            "InitiatingProcessSessionId": process["CreatedProcessSessionId"],
        }

    def network(self, process: dict[str, Any], scenario: str, expected: dict[str, Any] | None,
                host: str, ip: str, port: int, *, action: str = "ConnectionSuccess",
                parent: dict[str, Any] | None = None) -> None:
        initiator = self.initiator(process)
        if parent is not None:
            initiator.update(InitiatingProcessParentFileName=parent["FileName"],
                             InitiatingProcessParentId=parent["ProcessId"],
                             InitiatingProcessParentCreationTime=parent["ProcessCreationTime"])
        self.add("DeviceNetworkEvents", scenario, process["Timestamp"] + 15, expected,
                 ActionType=action, RemoteUrl=host, RemoteIP=ip, RemotePort=port,
                 RemoteIPType="Public" if ip else "", Protocol="Tcp", **initiator)

    def file(self, process: dict[str, Any], scenario: str, name: str,
             expected: dict[str, Any] | None, *, previous: str | None = None,
             size: int = 4096, folder: str = r"C:\fixture\trabalho") -> None:
        self.add("DeviceFileEvents", scenario, process["Timestamp"] + 30, expected,
                 ActionType="FileRenamed" if previous is not None else "FileCreated",
                 FileName=name, PreviousFileName=previous or "", FolderPath=folder,
                 PreviousFolderPath=folder if previous is not None else "",
                 FileSize=size, **self.initiator(process))


def remote_cases(f: Fixture) -> None:
    client = f.process("SCP com rede correlacionada, sem linha de processo duplicada", "scp.exe", None)
    f.network(client, "Conexão observada de cliente com capacidade de transferência",
              {"ConnectionStage": "ConnectionSuccess", "PotentialTransfer": True,
               "AuthorizationStatus": "NotAllowlisted"},
              "externo.hunt.invalid", "198.51.100.10", 22)
    failing = f.process("Cliente com tentativa correlacionada", "mstsc.exe", None)
    f.network(failing, "Tentativa RDP com falha",
              {"ConnectionStage": "ConnectionFailed", "AuthorizationStatus": "NotAllowlisted"},
              "rdp.hunt.invalid", "203.0.113.10", 3389, action="ConnectionFailed")
    f.process("SSH sem evento de rede, com destino somente declarado", "ssh.exe",
              {"ConnectionStage": "ProcessOnly", "AuthorizationStatus": "Indeterminate"},
              "ssh.exe servidor.hunt.invalid")
    host_cases = (
        ("host-aprovado.hunt.invalid", "198.51.100.11", "Authorized", "Host exato"),
        ("sub.dominio-aprovado.hunt.invalid", "198.51.100.12", "Authorized", "Domínio permitido"),
        ("outrodominio-aprovado.hunt.invalid", "198.51.100.13", "NotAllowlisted", "Destino observado sem correspondência"),
        ("cidr.hunt.invalid", "192.0.2.42", "Authorized", "Endereço ou CIDR IPv4 permitido"),
        ("", "", "Indeterminate", "Sem destino identificável"),
    )
    for host, ip, status, reason in host_cases:
        process = f.process(f"Cliente correlacionado: {reason}", "ssh.exe", None)
        f.network(process, reason, {"AuthorizationStatus": status, "AuthorizationReason": reason},
                  host, ip, 22)
    noise = f.process("Navegador fora do escopo da consulta", "msedge.exe", None)
    f.network(noise, "HTTPS comum não monitorado no caso", None, "web.hunt.invalid", "192.0.2.99", 443)


def git_cases(f: Fixture) -> None:
    f.process("Clone HTTPS de repositório aprovado", "git.exe",
              {"Operation": "clone", "Direction": "PotentialReceive", "AuthorizationStatus": "Authorized",
               "RepositoryKey": "git.hunt.invalid/projeto/repo-aprovado"},
              "git.exe clone https://git.hunt.invalid/projeto/repo-aprovado.git")
    f.process("Push com repositório explícito fora da lista", "git.exe",
              {"Operation": "push", "Direction": "PotentialSend", "AuthorizationStatus": "NotAllowlisted",
               "RepositoryKey": "git.hunt.invalid/projeto/repo-externo"},
              "git.exe push ssh://git@git.hunt.invalid/projeto/repo-externo.git")
    push = f.process("Push com alias e host corroborado por filho SSH", "git.exe",
                     {"Operation": "push", "AuthorizationStatus": "Indeterminate",
                      "ObservedGitPeers": ["git.hunt.invalid"]}, "git.exe push origin")
    child = f.process("SSH filho sem linha de operação Git própria", "ssh.exe", None, offset=35)
    f.network(child, "Rede Git atribuída ao filho SSH",
              {"Operation": "network", "Evidence": "Network", "AuthorizationStatus": "Indeterminate"},
              "git.hunt.invalid", "198.51.100.22", 22, parent=push)
    f.process("Bundle sem destino remoto", "git.exe",
              {"Operation": "bundle", "Direction": "LocalOperation", "AuthorizationStatus": "NotApplicable"},
              "git.exe bundle create fixture.bundle HEAD")
    f.process("Operação Git fora do filtro", "git.exe", None, "git.exe status")


def virtualization_cases(f: Fixture) -> None:
    f.process("Worker de VirtualBox", "VirtualBoxVM.exe",
              {"ProductFamily": "Hypervisor", "Activity": "VMWorkerObserved"})
    f.process("Criação ou importação solicitada", "VBoxManage.exe",
              {"ProductFamily": "Hypervisor", "Activity": "VMCreateOrImportCommand"},
              "VBoxManage.exe createvm")
    f.process("Execução de container solicitada", "docker.exe",
              {"ProductFamily": "Container", "Activity": "ContainerCreateOrStartCommand"},
              "docker.exe run")
    f.process("Importação WSL solicitada", "wsl.exe",
              {"ProductFamily": "Subsystem", "Activity": "SubsystemImportCommand"}, "wsl.exe --import")
    f.process("Montagem de disco solicitada", "powershell.exe",
              {"Activity": "VirtualDiskMountCommand"}, "powershell.exe Mount-VHD")
    f.process("Serviço VirtualBox aprovado", "VBoxSVC.exe",
              {"Activity": "BackgroundComponent", "IsBackground": True, "AuthorizationStatus": "Authorized"})
    vmm = f.process("Serviço Hyper-V em segundo plano", "vmcompute.exe",
                    {"Activity": "BackgroundComponent", "IsBackground": True})
    f.file(vmm, "Criação de disco de Hyper-V", "fixture.vhdx",
           {"Evidence": "File", "ProductFamily": "Hypervisor", "Activity": "VirtualDiskFileCreated"})
    f.file(vmm, "Renomeação de disco virtual", "fixture2.vhdx",
           {"Evidence": "File", "Activity": "VirtualDiskFileRenamed"}, previous="fixture.vhdx")
    f.file(vmm, "Arquivo alheio à virtualização", "fixture.md", None)


def tunnel_cases(f: Fixture) -> None:
    vpn = f.process("Execução do cliente VPN", "openvpn.exe",
                    {"ToolFamily": "VPN", "ConnectionStage": "ProcessOnly", "AuthorizationStatus": "Indeterminate"})
    f.network(vpn, "Rede VPN fora da lista",
              {"ToolFamily": "VPN", "ConnectionStage": "ConnectionSuccess", "AuthorizationStatus": "NotAllowlisted"},
              "vpn-externa.hunt.invalid", "198.51.100.30", 1194)
    f.network(vpn, "Rede VPN para servidor aprovado",
              {"ConnectionStage": "ConnectionSuccess", "AuthorizationStatus": "Authorized"},
              "vpn-aprovada.hunt.invalid", "192.0.2.30", 1194)
    f.network(vpn, "Falha de conexão VPN", {"ConnectionStage": "ConnectionFailed"},
              "vpn-falha.hunt.invalid", "203.0.113.30", 1194, action="ConnectionFailed")
    f.process("Invocação SSH com indicador sintético de encaminhamento", "ssh.exe",
              {"ToolFamily": "SshForwarding", "ConnectionStage": "ProcessOnly"}, "ssh.exe -D")
    editor = f.process("Processo gerador de eventos sintéticos de registro", "fixture-editor.exe", None)
    registry_key = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    f.add("DeviceRegistryEvents", "Valor de proxy escrito", 48,
          {"ToolFamily": "ProxyConfiguration", "ConnectionStage": "ProxyRegistryChange", "ValuePresent": True},
          ActionType="RegistryValueSet", RegistryKey=registry_key, RegistryValueName="ProxyServer",
          RegistryValueData="proxy.hunt.invalid:8080", **f.initiator(editor))
    f.add("DeviceRegistryEvents", "Outra chave de registro fora do escopo", 49, None,
          ActionType="RegistryValueSet", RegistryKey=r"HKEY_CURRENT_USER\Software\Fixture",
          RegistryValueName="ProxyServer", RegistryValueData="fixture", **f.initiator(editor))
    f.network(editor, "Rede pública comum sem ferramenta monitorada", None,
              "web.hunt.invalid", "203.0.113.31", 443)


def rename_cases(f: Fixture) -> None:
    editor = f.process("Editor sem saída de processo na consulta de arquivos", "fixture-editor.exe", None)
    patterns = (
        ("Fonte com extensão trocada", "source.py", "source.txt", "ChangedToCommonDisguiseExtension"),
        ("Configuração sem extensão", "config.json", "config", "ExtensionRemoved"),
        ("Extensão dupla", "app.js", "app.js.tmp", "OriginalNameKeptAsPrefix"),
        ("Dotfile com extensão acrescentada", ".env", ".env.backup", "OriginalNameKeptAsPrefix"),
        ("Extensão fora da referência", "dados.csv", "dados.fixturealpha", "ExtensionOutsideReferenceList"),
    )
    for label, previous, current, change_type in patterns:
        f.file(editor, label, current, {"ChangeType": change_type, "IsBurst": False}, previous=previous)
    f.file(editor, "Somente capitalização da extensão muda", "dados.CSV", None, previous="dados.csv")
    f.file(editor, "Extensão original fora da lista", "imagem.txt", None, previous="imagem.bmp")
    build = f.process("Processo de build sintético", "builder.exe", None)
    f.file(build, "Renomeação em contexto explicitamente autorizado", "build.tmp",
           {"AuthorizationStatus": "Authorized"}, previous="build.json", folder=OUTPUT_DIR)
    bulk = f.process("Processo de renomeação em lote", "fixture-bulk.exe", None)
    for index in range(25):
        f.file(bulk, "Lote de 25 renomeações pelo mesmo processo", f"lote-{index:02}.fixturebulk",
               {"IsBurst": True, "RenameEventsInBucket": 25}, previous=f"lote-{index:02}.sql")


def archive_cases(f: Fixture) -> None:
    archiver = f.process("Comando de compactação com flags em telemetria sintética", "7z.exe",
                         {"Activity": "ArchiveCreationCommand", "PasswordFlagObserved": True,
                          "SplitFlagObserved": True, "RecursiveFlagObserved": True,
                          "SourceCodeArgumentHint": True, "DataArgumentHint": True},
                         "7z.exe a -p -v1m -r fixture.7z fixture.py fixture.csv")
    f.file(archiver, "Parte de arquivo criada, grande e correlacionada ao comando", "fixture.7z.001",
           {"Activity": "ArchiveCreatedWithCommandEvidence", "CorrelatedProcess": True,
            "IsSplitName": True, "IsLargeArtifact": True, "IsTemporaryDirectory": True},
           folder=r"C:\fixture\tmp", size=104857601)
    extract = f.process("Extração isolada ocultada por padrão", "7z.exe", None, "7z.exe x")
    f.file(extract, "Arquivo compactado criado pela extração de outro", "aninhado.zip",
           {"Activity": "ArchiveArtifactDuringExtraction", "CorrelatedProcess": True})
    installer = f.process("Instalador, coletado apenas pelo artefato no caso", "msiexec.exe", None)
    f.file(installer, "Artefato de instalador", "pacote.cab", {"Activity": "InstallerArchiveArtifact"})
    gui = f.process("Explorer, coletado apenas pelos artefatos no caso", "explorer.exe", None)
    f.file(gui, "Artefato gráfico em pasta aprovada", "aprovado.zip",
           {"Activity": "GuiArchiveArtifact", "AuthorizationStatus": "Authorized"}, folder=OUTPUT_DIR)
    f.file(gui, "Arquivo comum fora do filtro de formatos", "notas.txt", None)
    for index in range(10):
        f.file(gui, "Série de artefatos gráficos no mesmo dispositivo e intervalo", f"serie-{index:02}.zip",
               {"Activity": "GuiArchiveArtifact", "IsFrequent": True})


BUILDERS = (remote_cases, git_cases, virtualization_cases, tunnel_cases, rename_cases, archive_cases)


def kql_value(value: Any, kind: str) -> str:
    if kind == "dynamic":
        return "dynamic(" + json.dumps(value, ensure_ascii=False, separators=(",", ":")) + ")"
    if kind == "string":
        return json.dumps(value if value is not None else "", ensure_ascii=False)
    # Datetimes estão no datatable como deslocamentos em segundos (long).
    if kind in {"long", "datetime"}:
        return "long(null)" if value is None else str(value)
    if kind == "int":
        return "int(null)" if value is None else f"int({value})"
    raise ValueError(f"Tipo KQL não suportado: {kind}")


def render_table(name: str, types: dict[str, str], rows: list[dict[str, Any]]) -> str:
    labels = [f"{key}Offset:long" if kind == "datetime" else f"{key}:{kind}"
              for key, kind in types.items()]
    values = (", ".join(kql_value(row.get(key), kind) for key, kind in types.items()) for row in rows)
    body = ",\n    ".join(values)
    declaration = f"let {name} = datatable({', '.join(labels)})[\n    {body}\n]"
    dates = [key for key, kind in types.items() if kind == "datetime"]
    if dates:
        declaration += "\n| extend " + ", ".join(f"{key} = FixtureStart + 1s * {key}Offset" for key in dates)
        declaration += "\n| project-away " + ", ".join(f"{key}Offset" for key in dates)
    return declaration + ";"


def replace_setting(query: str, setting: str, value: str) -> str:
    pattern = re.compile(rf"^([ \t]*let[ \t]+{re.escape(setting)}[ \t]*=[ \t]*)[^;\n]+;", re.MULTILINE)
    updated, count = pattern.subn(lambda match: match[1] + value + ";", query)
    if count != 1:
        raise ValueError(f"O KQL deve ter uma configuração {setting} no formato let {setting} = …;")
    return updated


def render_query(hunt: int, query: str, events: list[Event], mode: str) -> str:
    tables_used: set[str] = set()

    def substitute_source(match: re.Match[str]) -> str:
        tables_used.add(match[2])
        return match[1] + "Fixture" + match[2]

    query = TABLE_PATTERN.sub(substitute_source, query)
    if tables_used != TABLES_BY_HUNT[hunt]:
        raise ValueError(f"HUNT-{hunt:03}: fontes diferentes das esperadas. Use o arquivo KQL original.")
    # Evita que uma edição incompatível leia telemetria real por outra forma de referência.
    without_comments = "\n".join(line for line in query.splitlines() if not line.lstrip().startswith("//"))
    if re.search(r"\bDevice\w*(?:Events|Info)\b|\b(?:database|cluster|table|external_table)\s*\(",
                 without_comments):
        raise ValueError(f"HUNT-{hunt:03}: referência a fonte de telemetria não substituída.")
    for field_name, value in AUTHORIZATION[hunt].items():
        query = replace_setting(query, field_name, kql_value(value, "dynamic"))
    query = replace_setting(query, "Lookback", "1h")
    query = replace_setting(query, "IncludeAuthorized", "true")

    definitions = [
        f"// HUNT-{hunt:03} | SOMENTE TELEMETRIA FICTÍCIA | Modo: {mode}",
        "// As datas se deslocam juntas a cada execução. As whitelists são exemplos fictícios.",
        "let FixtureStart = bin(now(), 30m) - 29m;",
    ]
    for table, types in SCHEMAS.items():
        if table in tables_used:
            definitions.append(render_table("Fixture" + table, types, [
                event.row for event in events if event.table == table
            ]))
    expectations = [
        {"ReportId": event.row["ReportId"], "CenarioSintetico": event.scenario,
         "Esperado": int(event.expected is not None), "CamposEsperados": event.expected or {}}
        for event in events
    ]
    definitions.append(render_table(
        "FixtureExpected",
        schema("ReportId:long CenarioSintetico:string Esperado:long CamposEsperados:dynamic"),
        expectations,
    ))
    definitions.append("let FixtureHunt = () {\n" + query.strip() + "\n};")

    if mode == "eventos":
        definitions.append("""FixtureHunt()
| join kind=leftouter (FixtureExpected | project ReportId, CenarioSintetico) on ReportId
| project-away ReportId1
| order by Timestamp desc""")
    else:
        definitions.append("""let FixtureObserved =
    FixtureHunt()
    | project ReportId, CamposRetornados = pack_all()
    | summarize Retornado = count(), CamposRetornados = take_any(CamposRetornados) by ReportId;
FixtureExpected
| join kind=leftouter (FixtureObserved) on ReportId
| extend Retornado = coalesce(Retornado, 0)
| mv-apply Campo = array_concat(bag_keys(CamposEsperados), dynamic([""])) to typeof(string) on (
    summarize CamposDivergentes = make_set_if(Campo, isnotempty(Campo)
        and tostring(CamposEsperados[Campo]) != tostring(CamposRetornados[Campo]))
)
| extend Resultado = iff(Esperado == Retornado and array_length(CamposDivergentes) == 0, "OK", "FALHOU")
| project Resultado, ReportId, CenarioSintetico, Esperado, Retornado, CamposDivergentes, CamposEsperados
| order by Resultado asc, ReportId asc""")
    return "\n".join(line for part in definitions for line in part.splitlines() if line.strip()) + "\n"


def write_outputs(queries_dir: Path, output_dir: Path, batches: int, mode: str) -> tuple[int, int]:
    generated = []
    for hunt, build in enumerate(BUILDERS, start=1):
        prefix = f"HUNT-{hunt:03}"
        originals = sorted(queries_dir.glob(prefix + "-*.kql"))
        if len(originals) != 1:
            raise ValueError(f"Esperado um arquivo {prefix}-*.kql em {queries_dir}. Encontrados: {len(originals)}.")
        original = originals[0]
        events = []
        for batch in range(1, batches + 1):
            fixture = Fixture(hunt, batch)
            build(fixture)
            events.extend(event for event in fixture.events if event.table in TABLES_BY_HUNT[hunt])
        text = render_query(hunt, original.read_text(encoding="utf-8-sig"), events, mode)
        generated.append((hunt, output_dir / f"SIMULADO-{original.name}", text, events))

    jsonl_path = output_dir / "eventos-sinteticos.jsonl"
    csv_path = output_dir / "gabarito.csv"
    outputs = [item[1] for item in generated] + [jsonl_path, csv_path]
    conflicts = [path.name for path in outputs if path.exists()]
    if conflicts:
        raise ValueError("Arquivos de saída já existem. Escolha outra pasta: " + ", ".join(conflicts))
    output_dir.mkdir(parents=True, exist_ok=True)
    for _, path, text, _ in generated:
        with path.open("x", encoding="utf-8") as stream:
            stream.write(text)

    now = datetime.now(timezone.utc)
    # Mesmo bucket do KQL, calculado no instante da exportação JSONL.
    base = now.replace(minute=now.minute // 30 * 30, second=0, microsecond=0) - timedelta(minutes=29)
    input_count = output_count = 0
    with (
        jsonl_path.open("x", encoding="utf-8") as raw,
        csv_path.open("x", encoding="utf-8-sig", newline="") as truth,
    ):
        writer = csv.writer(truth)
        writer.writerow(["HuntId", "Tabela", "ReportId", "Cenario", "LinhasEsperadas", "CamposEsperados"])
        for hunt, _, _, events in generated:
            hunt_id = f"HUNT-{hunt:03}"
            for event in events:
                fields = {}
                for key, kind in SCHEMAS[event.table].items():
                    value = event.row.get(key, DEFAULTS[kind])
                    if kind == "datetime" and value is not None:
                        value = (base + timedelta(seconds=value)).isoformat().replace("+00:00", "Z")
                    fields[key] = value
                raw.write(json.dumps({"HuntId": hunt_id, "Tabela": event.table, "Evento": fields},
                                     ensure_ascii=False) + "\n")
                expected = int(event.expected is not None)
                writer.writerow([hunt_id, event.table, event.row["ReportId"], event.scenario, expected,
                                 json.dumps(event.expected or {}, ensure_ascii=False)])
                input_count += 1
                output_count += expected
    return input_count, output_count


def installed_program(name: str) -> str | None:
    path = shutil.which(name)
    if not path or (os.name == "nt" and Path(path).suffix.lower() != ".exe"):
        return None
    return os.path.abspath(path)


def run_local(command: list[str], folder: Path, env: dict[str, str] | None = None) -> None:
    subprocess.run(command, cwd=folder, env=env, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=15, check=True)


def live_remote(folder: Path, _batches: int) -> tuple[str, list[str]]:
    ssh = installed_program("ssh")
    if ssh is None:
        return "Ignorado", ["Cliente OpenSSH não encontrado no PATH."]
    config = folder / "ssh_config_vazio"
    config.write_text("# Empty configuration for the local fixture.\n", encoding="ascii")
    run_local([ssh, "-V"], folder)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        command = [ssh, "-F", str(config), "-o", "BatchMode=yes", "-o", "ConnectTimeout=3",
                   "-T", "-p", str(port), "fixture@127.0.0.1"]
        with subprocess.Popen(command, cwd=folder, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
            try:
                peer, _ = listener.accept()
            except TimeoutError:
                return "Parcial", ["Execução de SSH criada. O socket local não aceitou a conexão a tempo."]
            else:
                # Encerra o socket ao aceitar TCP. Não implementa SSH nem autenticação.
                peer.close()
            finally:
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
    return "Executado", [
        "Execução de ssh -V para o ramo ProcessOnly.",
        f"Conexão TCP aceita em 127.0.0.1:{port} e encerrada antes de qualquer autenticação.",
        "O sensor pode não registrar a conexão de loopback.",
    ]


def live_git(folder: Path, _batches: int) -> tuple[str, list[str]]:
    git = installed_program("git")
    if git is None:
        return "Ignorado", ["Git não encontrado no PATH."]
    source = folder / "repositorio-ficticio"
    clone = folder / "clone-local"
    templates = folder / "templates-vazios"
    templates.mkdir()
    env = {name: value for name, value in os.environ.items() if not name.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="file",
               GIT_TEMPLATE_DIR=str(templates), GIT_TERMINAL_PROMPT="0")
    run_local([git, "init", "--quiet", str(source)], folder, env)
    run_local([git, "clone", str(source), str(clone)], folder, env)
    host = folder.parent.name.replace("_", "-") + ".example.invalid"
    url = f"https://{host}/fixture/repositorio-ficticio.git"
    run_local([git, "-C", str(clone), "remote", "add", "fixture", url], folder, env)
    return "Executado", [
        "Clone inteiramente local de um repositório vazio criado pelo script.",
        f"URL fictícia cadastrada na configuração do clone: {url}",
        "Nenhum envio, recebimento ou contato com um servidor Git externo.",
    ]


def probe_version(folder: Path, clients: tuple[tuple[str, str], ...]) -> str | None:
    for name, argument in clients:
        program = installed_program(name)
        if program is None:
            continue
        try:
            run_local([program, argument], folder)
        except (OSError, subprocess.SubprocessError):
            continue
        return f"{name} {argument}"
    return None


def live_virtualization(folder: Path, _batches: int) -> tuple[str, list[str]]:
    # O conteúdo é um marcador de texto e nunca é montado como disco virtual.
    disk = folder / "marcador-disco-ficticio.vhdx"
    disk.write_text("Marcador de telemetria para HUNT-003. Este arquivo contém somente texto.\n", encoding="utf-8")
    disk.rename(folder / "marcador-disco-renomeado.vhdx")
    probe = probe_version(folder, (("docker", "--version"), ("podman", "--version"),
                                   ("VBoxManage", "--version"), ("wsl", "--help")))
    steps = ["Criação e renomeação de marcador com extensão .vhdx para o ramo de arquivo."]
    if probe is None:
        return "Parcial", steps + ["Nenhuma ferramenta disponível respondeu à consulta local de versão ou ajuda."]
    return "Executado", steps + [f"Sonda de processo de virtualização: {probe}"]


def live_tunnel(folder: Path, _batches: int) -> tuple[str, list[str]]:
    probe = probe_version(folder, (("openvpn", "--version"), ("wg", "--version"),
                                   ("tailscale", "version"), ("cloudflared", "--version"),
                                   ("ngrok", "version"), ("tor", "--version")))
    if probe is None:
        return "Ignorado", ["Nenhum cliente monitorado respondeu ao comando de versão."]
    return "Parcial", [f"Execução criada para o ramo ProcessOnly: {probe}",
                        "Nenhuma sessão VPN, proxy, túnel ou alteração de Registro foi iniciada."]


def live_renames(folder: Path, batches: int) -> tuple[str, list[str]]:
    extensions = (("py", "txt"), ("csv", "dat"), ("js", "js.tmp"), ("json", ""), ("sql", "fixture"))
    originals = []
    for index in range(60 * batches):
        before, after = extensions[index % len(extensions)]
        stem = f"amostra-{index:05}"
        source = folder / f"{stem}.{before}"
        source.write_text("Conteúdo fictício para validação de renomeação.\n", encoding="utf-8")
        target = folder / (f"{stem}.{after}" if after else stem)
        originals.append((source, target))
    for source, target in originals:
        source.rename(target)
    return "Executado", [f"{len(originals)} renomeações de arquivos fictícios pelo mesmo processo."]


def live_archives(folder: Path, batches: int) -> tuple[str, list[str]]:
    source = folder / "entrada"
    source.mkdir()
    example = source / "contatos-ficticios.csv"
    example.write_text("id,nome\n1,Pessoa fictícia\n", encoding="utf-8")
    (source / "exemplo.py").write_text("# Arquivo de exemplo para telemetria\n", encoding="utf-8")
    explicit_archive = folder / "amostra-cli.zip"
    run_local([sys.executable, "-I", "-m", "zipfile", "-c", str(explicit_archive), str(source)], folder)
    for index in range(10 * batches - 1):
        path = folder / f"amostra-{index:05}.zip"
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.write(example, example.name)
    return "Executado", [
        f"{10 * batches} ZIPs criados exclusivamente com arquivos fictícios gerados nesta pasta.",
        "Um ZIP foi criado por python -m zipfile para exercitar a correlação de processo e arquivo.",
    ]


def generate_live_activity(output: Path, batches: int) -> tuple[Path, bool]:
    output.mkdir(parents=True, exist_ok=True)
    run_folder = Path(tempfile.mkdtemp(prefix="mde-hunt-", dir=output.resolve()))
    start = datetime.now(timezone.utc)
    checks = (live_remote, live_git, live_virtualization, live_tunnel, live_renames, live_archives)
    results = []
    for hunt, check in enumerate(checks, start=1):
        hunt_id = f"HUNT-{hunt:03}"
        folder = run_folder / hunt_id
        folder.mkdir()
        try:
            status, steps = check(folder, batches)
        except (OSError, subprocess.SubprocessError) as error:
            # O comando e os caminhos já estão descritos no cenário. Evita gravar stderr no manifesto.
            status = "Erro"
            steps = [f"Etapa interrompida ({type(error).__name__}). Pode ter havido atividade parcial."]
        results.append({"Consulta": hunt_id, "StatusDaAtividadeLocal": status, "Etapas": steps})
        print(f"{hunt_id}: {status}", flush=True)
    manifest = {
        "Endpoint": socket.gethostname(),
        "Marcador": run_folder.name,
        "InicioUTC": start.isoformat(),
        "FimUTC": datetime.now(timezone.utc).isoformat(),
        "Pasta": str(run_folder),
        "Resultados": results,
    }
    manifest_path = run_folder / "manifesto-mde.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest_path, any(item["StatusDaAtividadeLocal"] == "Erro" for item in results)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Gera atividade local controlada ou KQL sintético para HUNT-001 a HUNT-006.")
    parser.add_argument("--consultas", type=Path, default=Path.cwd(),
                        help="pasta que contém os seis arquivos KQL originais (padrão: pasta atual)")
    parser.add_argument("--saida", type=Path, default=Path("massa_hunting"),
                        help="pasta de saída (padrão: massa_hunting)")
    parser.add_argument("--lotes", type=int, default=1,
                        help="multiplicador dos casos sintéticos ou do volume de renomeações e ZIPs (padrão: 1)")
    parser.add_argument("--modo", choices=("conferir", "eventos", "real"), default="conferir",
                        help="conferir valida o gabarito; eventos gera os KQLs sintéticos; real cria atividade local")
    args = parser.parse_args()
    if args.lotes < 1:
        parser.error("--lotes precisa ser um inteiro positivo")
    try:
        if args.modo == "real":
            manifest, failed = generate_live_activity(args.saida, args.lotes)
            print(f"Manifesto com endpoint, marcador e janela UTC: {manifest}")
            if failed:
                parser.exit(1, "Uma ou mais etapas locais falharam. Consulte o manifesto.\n")
            return
        input_count, output_count = write_outputs(args.consultas, args.saida, args.lotes, args.modo)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Erro: {error}\n")
    print(f"Gerados {input_count} eventos sintéticos, com {output_count} linhas de detecção esperadas.")
    print(f"Seis KQLs, eventos-sinteticos.jsonl e gabarito.csv em {args.saida.resolve()}")


if __name__ == "__main__":
    main()
