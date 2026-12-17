function process_bundle_392(lab, artifact, digest) {
    const output = lab.stage("bundle", artifact);
    return output;
}
