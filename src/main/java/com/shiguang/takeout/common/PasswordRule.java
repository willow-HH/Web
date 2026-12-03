package com.shiguang.takeout.common;

import java.util.regex.Pattern;

/**
 * 强密码规则（登录、新增账号、修改密码共用同一份）。
 *
 * 规则：不少于 8 位，且同时包含
 *   ① 小写字母  (?=.*[a-z])
 *   ② 大写字母  (?=.*[A-Z])
 *   ③ 特殊符号  (?=.*[^A-Za-z0-9\s])   （非字母、非数字、非空白）
 *
 * 四个断言都只是「零宽断言」，只检查存不存在，不消耗字符；
 * 最后的 .{8,} 才是真正校验总长度。
 */
public final class PasswordRule {

    public static final String MESSAGE = "密码不少于8位，且必须包含大写字母、小写字母和特殊符号";

    public static final String REGEX =
            "^(?=.*[a-z])(?=.*[A-Z])(?=.*[^A-Za-z0-9\\s]).{8,}$";

    public static final Pattern PATTERN = Pattern.compile(REGEX);

    private PasswordRule() {
    }

    public static boolean isValid(String password) {
        return password != null && PATTERN.matcher(password).matches();
    }
}
