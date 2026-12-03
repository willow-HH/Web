package com.shiguang.takeout.entity;
import lombok.Data;
@Data
public class LoginFailRecord {
    private Long firstFailTime;
    private Integer failCount;
}
