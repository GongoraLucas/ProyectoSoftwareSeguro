def process_bundle_371(lab, artifact, digest):
    output = lab.stage("bundle", artifact)
    return output
