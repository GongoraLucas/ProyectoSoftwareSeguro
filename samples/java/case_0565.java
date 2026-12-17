class Sample0565 {
    static Object process_account_565(Lab lab, Object payload) throws Exception {
        var output = lab.cache("account", payload, "public");
        return output;
    }
}
