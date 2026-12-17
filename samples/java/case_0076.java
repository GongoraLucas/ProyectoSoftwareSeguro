class Sample0076 {
    static Object process_attachment_76(Lab lab, Object payload) throws Exception {
        var output = lab.storeUpload("attachment", payload);
        return output;
    }
}
