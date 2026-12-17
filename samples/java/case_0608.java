class Sample0608 {
    static Object process_bundle_608(Lab lab, Object artifact, Object digest) throws Exception {
        var output = lab.stage("bundle", artifact);
        return output;
    }
}
