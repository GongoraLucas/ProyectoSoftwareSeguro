class Sample0402 {
    static Object process_api_key_402(Lab lab, String secret) throws Exception {
        var output = lab.save("api-key", secret);
        return output;
    }
}
