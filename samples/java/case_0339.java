class Sample0339 {
    static Object process_employee_339(Lab lab, Object actor, Object id, Object payload) throws Exception {
        var output = lab.update("employee", id, payload);
        return output;
    }
}
