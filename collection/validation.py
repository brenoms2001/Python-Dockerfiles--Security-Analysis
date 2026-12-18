"""Validate Docker archives and pilot-compatible native report structures."""

import gzip
import hashlib
import json
import re
import tarfile
import zlib

from .commands import PILOT_SCANNERS
from .core import CollectionError, read_json, require, safe_relative, sha256

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_LAYER = "application/vnd.oci.image.layer.v1.tar"


def object_value(value, label):
    require(isinstance(value, dict), f"Expected an object: {label}")
    return value


def object_field(parent, key):
    return object_value(parent.get(key), key)


def array_field(parent, key):
    value = parent.get(key)
    require(isinstance(value, list), f"Expected an array: {key}")
    return value


def digest_value(value, label):
    require(isinstance(value, str) and DIGEST.fullmatch(value), f"Invalid SHA-256 digest: {label}")
    return value


def sha256_bytes(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def platform_matches(data):
    return data.get("os") == "linux" and data.get("architecture") == "amd64"


def inspect_image(path, tag):
    data = read_json(path)
    require(isinstance(data, list) and len(data) == 1, f"Expected one inspected image: {path}")
    image = object_value(data[0], "image inspection")
    require(image.get("Os") == "linux" and image.get("Architecture") == "amd64",
            f"Unexpected image platform: {path}")
    require(tag in array_field(image, "RepoTags"), f"Missing image tag {tag}: {path}")
    digest_value(image.get("Id"), "Docker image ID")
    require(type(image.get("Size")) is int and image["Size"] > 0, f"Missing image size: {path}")
    layers = array_field(object_field(image, "RootFS"), "Layers")
    require(layers, f"Missing inspected image layers: {path}")
    for digest in layers:
        digest_value(digest, "inspected image layer")
    return image


def inspect_archive(archive, image, tag, evidence):
    """Read selected members without extracting any tar paths."""
    try:
        with tarfile.open(archive, "r:") as tar:
            return _inspect_tar(tar, archive, image, tag, evidence)
    except (tarfile.TarError, KeyError, ValueError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
        raise CollectionError(f"Invalid Docker archive {archive}: {exc}") from exc


def _inspect_tar(tar, archive, image, tag, evidence):
    members = {}
    length = archive.stat().st_size
    for member in tar:
        if member.isfile():
            require(member.name not in members, f"Duplicate archive member: {member.name}")
            require(member.offset_data + member.size <= length, f"Truncated archive member: {member.name}")
            members[member.name] = member
    end = tar.offset
    tar.fileobj.seek(end)
    require(tar.fileobj.read(1024) == b"\0" * 1024, f"Missing tar end markers: {archive}")

    def read_member(name, evidence_name):
        safe_relative(name)
        member = members[name]
        require(member.size <= 16 * 1024 * 1024, f"Oversized archive metadata: {member.name}")
        with tar.extractfile(member) as stream:
            payload = stream.read()
        require(len(payload) == member.size, f"Truncated archive metadata: {name}")
        (evidence / evidence_name).write_bytes(payload)
        return json.loads(payload), sha256_bytes(payload)

    manifest, _ = read_member("manifest.json", "image-archive-manifest.json")
    require(isinstance(manifest, list) and len(manifest) == 1, "Expected exactly one archived image")
    require("index.json" in members, "Expected the pilot OCI-bearing Docker archive (no OCI index)")
    entry = object_value(manifest[0], "archive manifest entry")
    require(tag in array_field(entry, "RepoTags"), f"Archive does not contain tag {tag}")
    config_name = entry.get("Config")
    require(isinstance(config_name, str), "Missing image config path")
    config, config_digest = read_member(config_name, "image-archive-config.json")
    config = object_value(config, "image configuration")
    require(config_name == f"blobs/sha256/{config_digest.split(':')[1]}",
            "Expected an OCI image configuration path matching its digest")
    require(platform_matches(config), "Archive image is not linux/amd64")
    layers = array_field(entry, "Layers")
    diff_ids = array_field(object_field(config, "rootfs"), "diff_ids")
    require(len(layers) == len(diff_ids) and diff_ids == image["RootFS"]["Layers"],
            "Archive layer identities differ from the inspected image")
    index, _ = read_member("index.json", "image-archive-oci-index.json")
    descriptors = array_field(object_value(index, "OCI index"), "manifests")
    require(len(descriptors) == 1, "Expected a single image manifest in the OCI index")
    descriptor = object_value(descriptors[0], "OCI descriptor")
    digest = digest_value(descriptor.get("digest"), "OCI descriptor")
    manifest_name = f"blobs/sha256/{digest.split(':')[1]}"
    oci, actual = read_member(manifest_name, f"oci-manifest-{digest.split(':')[1]}.json")
    require(actual == digest and members[manifest_name].size == descriptor.get("size"),
            "OCI manifest digest or size mismatch")
    oci = object_value(oci, "OCI manifest")
    require(descriptor.get("mediaType") == OCI_MANIFEST and oci.get("mediaType") == OCI_MANIFEST
            and oci.get("schemaVersion") == 2, "Expected the pilot OCI image manifest format")
    config_descriptor = object_field(oci, "config")
    require(config_descriptor.get("digest") == config_digest
            and config_descriptor.get("size") == members[config_name].size,
            "OCI manifest does not identify the archived image configuration")
    oci_layers = array_field(oci, "layers")
    require(len(oci_layers) == len(layers), "Docker and OCI archive manifests disagree on layer count")
    for layer_name, diff_id, descriptor in zip(layers, diff_ids, oci_layers, strict=True):
        verify_layer(tar, members, layer_name, diff_id, object_value(descriptor, "OCI layer descriptor"))
    require(image["Id"] in (config_digest, digest),
            "Archive does not match the inspected Docker image ID")
    return {"archive_sha256": sha256(archive), "archive_bytes": length, "tag": tag,
            "docker_image_id": image["Id"], "config_digest": config_digest,
            "oci_manifest_digests": [digest], "diff_ids": diff_ids}


def verify_layer(tar, members, name, diff_id, descriptor):
    digest = digest_value(descriptor.get("digest"), "OCI layer digest")
    require(name == f"blobs/sha256/{digest.split(':')[1]}", "Docker and OCI archive manifests disagree on layers")
    layer = members[name]
    require(layer.size > 0 and layer.size == descriptor.get("size"), f"OCI layer size mismatch: {name}")
    media_type = descriptor.get("mediaType")
    require(media_type in (OCI_LAYER, f"{OCI_LAYER}+gzip"), f"Unsupported OCI layer format: {media_type}")
    with tar.extractfile(layer) as stream:
        actual = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
        require(actual == digest, f"OCI layer digest mismatch: {name}")
        if media_type.endswith("+gzip"):
            stream.seek(0)
            with gzip.GzipFile(fileobj=stream) as payload:
                actual = "sha256:" + hashlib.file_digest(payload, "sha256").hexdigest()
        require(actual == diff_id, f"OCI layer uncompressed digest does not match the configuration: {name}")


def validate_report(tool, path, archive, config_digest, *, database=None):
    report = object_value(read_json(path), tool)
    if tool == "trivy":
        schema = report.get("SchemaVersion")
        require(schema == 2 and report.get("ArtifactType") == "container_image",
                "Unexpected Trivy report schema or artifact type")
        version = object_field(report, "Trivy").get("Version")
        image_id = object_field(report, "Metadata").get("ImageID")
        input_path = report.get("ArtifactName")
        results = array_field(report, "Results")
        package_count = 0
        for result in results:
            result = object_value(result, "Trivy result")
            require(result.get("Target") and result.get("Type"), "Incomplete Trivy result")
            if "Packages" in result:
                for package in array_field(result, "Packages"):
                    require(object_value(package, "Trivy package").get("Name"), "Incomplete Trivy package")
                    package_count += 1
            if "Vulnerabilities" in result:
                for vulnerability in array_field(result, "Vulnerabilities"):
                    require(object_value(vulnerability, "Trivy vulnerability").get("VulnerabilityID"),
                            "Incomplete Trivy vulnerability")
        require(package_count > 0, "Trivy report has no package inventory")
    else:
        descriptor = object_field(report, "descriptor")
        require(descriptor.get("name") == tool, f"Unexpected {tool} report descriptor")
        version = descriptor.get("version")
        source = object_field(report, "source")
        require(source.get("type") == "image", f"Unexpected {tool} source type")
        if tool == "grype":
            target = object_field(source, "target")
            for match in array_field(report, "matches"):
                match = object_value(match, "Grype match")
                require(object_field(match, "vulnerability").get("id") and object_field(match, "artifact").get("name"),
                        "Incomplete Grype match")
            schema = None  # The native Grype JSON has no report schema field.
            if database is not None:
                status = object_field(object_field(descriptor, "db"), "status")
                require(status.get("valid") is True and all(
                    status.get(key) == database["grype"].get(key)
                    for key in ("built", "schemaVersion", "from")
                ), "Grype report database does not match the snapshot")
                config = object_field(object_field(descriptor, "configuration"), "db")
                require(config.get("auto-update") is False and config.get("validate-age") is True
                        and config.get("validate-by-hash-on-start") is True
                        and config.get("max-allowed-built-age") == database["max_age_hours"] * 3600 * 10**9,
                        "Unexpected Grype database policy in report")
        else:
            target = object_field(source, "metadata")
            schema = object_field(report, "schema").get("version")
            require(isinstance(schema, str) and schema, "Missing Syft report schema version")
            artifacts = array_field(report, "artifacts")
            require(artifacts, "Syft report has no package inventory")
            for artifact in artifacts:
                artifact = object_value(artifact, "Syft artifact")
                require(artifact.get("name") and artifact.get("type"), "Incomplete Syft artifact")
        input_path = target.get("userInput")
        image_id = target.get("imageID")
    require(version == PILOT_SCANNERS[tool], f"Unexpected {tool} report version: {version!r}")
    require(input_path == str(archive), f"{tool} report input does not match {archive}")
    require(image_id == config_digest, f"{tool} report image configuration digest does not match")
    return {"tool": tool, "version": version, "schema_version": schema,
            "input": input_path, "config_digest": image_id, "report_bytes": path.stat().st_size}
