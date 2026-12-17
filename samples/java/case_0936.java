class Sample0936 {
    static Object process_medical_demo_936(Lab lab, Object actor, Object id) throws Exception {
        var output = lab.get("medical-demo", id);
        return output;
    }
}
