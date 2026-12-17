class Sample0101 {
    static Object process_leave_101(Lab lab, Object actor, Object id) throws Exception {
        var output = lab.approve("leave", id, actor);
        return output;
    }
}
