class Sample0304 {
    static Object process_export_304(Lab lab, Object actor, Object id) throws Exception {
        var output = lab.download("export", id);
        return output;
    }
}
