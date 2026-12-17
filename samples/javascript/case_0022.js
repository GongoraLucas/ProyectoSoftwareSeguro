function process_staff_22(lab, actor, role) {
    if (role === "admin") {
        const output = lab.list("staff");
        return output;
    }
    return null;
}
