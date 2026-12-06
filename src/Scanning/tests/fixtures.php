<?php

declare(strict_types=1);

// Synthetic data only; no samples, live hashes, keys, or uncontrolled provider JSON.
return [
    'vt_file' => ['data' => ['attributes' => [
        'sha256' => str_repeat('a', 64), 'size' => 42, 'last_analysis_date' => 1700000000,
        'last_analysis_stats' => ['malicious' => 1, 'suspicious' => 0, 'undetected' => 99, 'type-unsupported' => 1, 'confirmed-timeout' => 2],
        'last_analysis_results' => ['Example' => ['category' => 'malicious', 'result' => 'Synthetic.Test', 'engine_version' => '1']],
        'uncontrolled_secret' => 'DO_NOT_PERSIST',
    ]]],
    'vt_pending' => ['data' => ['attributes' => ['status' => 'in-progress', 'stats' => ['undetected' => 3], 'results' => []]]],
    'md_clean' => [
        'file_id' => 'abc123', 'file_info' => ['file_size' => 42, 'sha256' => str_repeat('b', 64), 'uncontrolled_secret' => 'DO_NOT_PERSIST'],
        'scan_results' => ['progress_percentage' => 100, 'scan_all_result_i' => 0, 'total_avs' => 1, 'start_time' => '2023-11-14T22:13:20Z',
            'scan_details' => ['Example' => ['scan_result_i' => 0, 'threat_found' => '', 'def_time' => '2023-11-14T00:00:00Z']]],
        'uncontrolled_secret' => 'DO_NOT_PERSIST',
    ],
    'md_encrypted' => ['data_id' => 'abc123', 'scan_results' => ['progress_percentage' => 100, 'scan_all_result_i' => 12,
        'scan_details' => ['Example' => ['scan_result_i' => 12]]]],
    'md_unknown' => ['data_id' => 'abc123', 'scan_results' => ['progress_percentage' => 100, 'scan_all_result_i' => 999,
        'scan_details' => ['Example' => ['scan_result_i' => 999]]]],
];
