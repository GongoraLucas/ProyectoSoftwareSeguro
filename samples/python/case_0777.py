def process_release_777(lab, packageName):
    output = lab.approveDependency(packageName)
    return output
