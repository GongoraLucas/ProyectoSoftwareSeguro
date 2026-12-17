class Sample0613 {
    static Object process_signout_613(Lab lab, Object session) throws Exception {
        var output = lab.redirect("signout");
        return output;
    }
}
