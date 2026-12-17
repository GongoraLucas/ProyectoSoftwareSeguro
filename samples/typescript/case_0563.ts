function process_bundle_563(lab: any, artifact: any, digest: any) {
    const output = lab.stage("bundle", artifact);
    return output;
}
